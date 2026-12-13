"""Regressions for the AWS-mode fixes: operator/profile identity, SCP visibility vs discovery completeness, evidence
attribution and revisions, attack snapshots, lifecycle/locking, CloudTrail timing, verification windows and the S3 poller.
No real AWS calls: botocore Stubber, fake sessions and the fixture-backed recording adapter only."""
import gzip
import io
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest
from botocore.response import StreamingBody
from botocore.stub import Stubber

from app.adapters import aws_remediation
from app.adapters.aws_events import CloudTrailLogPoller
from app.adapters.aws_remediation import AwsLab
from app.core.lab_model import LabMap, principal_arn, utcnow
from test_aws_adapters import ACCT, NAMES, FakeSession, _stub_discovery, client, lab, settings
from test_v3_safety import IDS, _run, aws  # noqa: F401  (aws is a fixture)


def _op_settings(**kw):
    s = settings()
    s.operator_user_name = "aegistwin-lab-operator"
    for k, v in kw.items():
        setattr(s, k, v)
    return s


def _sts(arn, account=ACCT):
    c = client("sts")
    st = Stubber(c)
    st.add_response("get_caller_identity", {"Account": account, "Arn": arn, "UserId": "AIDAEXAMPLE"})
    st.activate()
    return c


# ------------------------------------------------------------------------------------------ operator identity
def test_operator_identity_requires_exact_authorized_arn():
    ok = AwsLab(_op_settings(), session=FakeSession({"sts": _sts(f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator")}))
    assert ok.validate_operator()["status"] == "PASS"
    other = AwsLab(_op_settings(), session=FakeSession({"sts": _sts(f"arn:aws:iam::{ACCT}:user/someone-else")}))
    r = other.validate_operator()
    assert r["status"] == "FAIL" and "not an authorized operator" in r["detail"]  # STS result is never trusted blindly
    wrong_acct = AwsLab(_op_settings(), session=FakeSession({"sts": _sts("arn:aws:iam::999999999999:user/aegistwin-lab-operator",
                                                                          "999999999999")}))
    assert wrong_acct.validate_operator()["status"] == "FAIL"


def test_assumed_role_operator_matches_only_a_configured_role_arn():
    role = f"arn:aws:iam::{ACCT}:role/ops-role"
    session_arn = f"arn:aws:sts::{ACCT}:assumed-role/ops-role/alice"
    assert principal_arn(session_arn) == role
    denied = AwsLab(_op_settings(), session=FakeSession({"sts": _sts(session_arn)}))
    assert denied.validate_operator()["status"] == "FAIL"
    allowed = AwsLab(_op_settings(authorized_operator_arns=[role]), session=FakeSession({"sts": _sts(session_arn)}))
    assert allowed.validate_operator()["status"] == "PASS"


def test_unresolvable_operator_blocks_live_mutation():
    from app.core.safety import SafetyError, validate_account

    c = client("sts")
    with Stubber(c) as st:
        st.add_client_error("get_caller_identity", "ExpiredToken")
        with pytest.raises(SafetyError, match="operator identity"):
            validate_account(AwsLab(_op_settings(), session=FakeSession({"sts": c})))


def test_operator_event_recognition_is_arn_based():
    lm = LabMap(ACCT, "us-east-1", dict(NAMES), ["aegistwin-lab-operator"])
    assert lm.is_operator(f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator", "aegistwin-lab-operator")
    # same user NAME in another account (or a role session named like it) is not the operator
    assert not lm.is_operator("arn:aws:iam::999999999999:user/aegistwin-lab-operator", "aegistwin-lab-operator")
    assert not lm.is_operator(f"arn:aws:sts::{ACCT}:assumed-role/aegistwin-lab-operator/x", "aegistwin-lab-operator")
    assert lm.is_operator(None, "aegistwin-lab-operator", ACCT)  # ARN-less record: name fallback in the lab account only
    assert not lm.is_operator(None, "aegistwin-lab-operator", "999999999999")


# ------------------------------------------------------------------------------------------ test profile bindings
class _Creds:
    def __init__(self, key):
        self.access_key = key


class _ProfileSession:
    def __init__(self, arn, key, account=ACCT):
        self._arn, self._key, self._account = arn, key, account

    def client(self, name, **kw):
        return _sts(self._arn, self._account)

    def get_credentials(self):
        return _Creds(self._key)


def _profile_lab(monkeypatch, arn, key):
    cfg = _op_settings(reports_test_profile="aegistwin-reports-test")
    monkeypatch.setattr(aws_remediation, "make_session", lambda profile, region, **kw: _ProfileSession(arn, key))
    return AwsLab(cfg, session=FakeSession({}))


def test_test_profile_binding_validates_arn_and_designated_key(monkeypatch):
    good = _profile_lab(monkeypatch, f"arn:aws:iam::{ACCT}:user/r-user", "AKIAREPORTSKEY000001")
    b = good.test_profile_binding("lab-reports-user")
    assert b["status"] == "PASS" and b["access_key_id"] != "AKIAREPORTSKEY000001"  # masked, never the full key
    assert good.test_session("lab-reports-user") is not None

    wrong_user = _profile_lab(monkeypatch, f"arn:aws:iam::{ACCT}:user/d-user", "AKIAREPORTSKEY000001")
    assert wrong_user.test_profile_binding("lab-reports-user")["status"] == "FAIL"
    assert wrong_user.test_session("lab-reports-user") is None  # an unchecked/mismatched profile is never used

    wrong_key = _profile_lab(monkeypatch, f"arn:aws:iam::{ACCT}:user/r-user", "AKIAOTHERKEY00000099")
    r = wrong_key.test_profile_binding("lab-reports-user")
    assert r["status"] == "FAIL" and "designated" in r["detail"] and "AKIAOTHERKEY00000099" not in json.dumps(
        {k: v for k, v in r.items() if k != "session"})


def test_monitoring_health_status_is_authoritative_and_identity_is_separate():
    ct, ev, sqs = client("cloudtrail"), client("events"), client("sqs")
    cfg = _op_settings()
    cfg.cloudtrail_name, cfg.eventbridge_rules = "trail", ["rule-a"]
    lab_ = AwsLab(cfg, session=FakeSession({"cloudtrail": ct, "events": ev, "sqs": sqs,
                                            "sts": _sts(f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator")}))
    with Stubber(ct) as sc, Stubber(ev) as se, Stubber(sqs) as sq:
        sc.add_response("get_trail_status", {"IsLogging": True})
        se.add_client_error("describe_rule", "ThrottlingException")
        sq.add_response("get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "3"}})
        health = lab_.monitoring_health()
    statuses = [(c["status"], c["ok"]) for c in health["checks"]]
    assert statuses == [("PASS", True), ("UNKNOWN", False), ("PASS", True)]  # UNKNOWN is never ok
    assert health["status"] == "UNKNOWN"
    ids = {c["check"]: c["status"] for c in health["identity_checks"]}
    assert ids["Operator identity"] == "PASS"
    assert all(v == "UNKNOWN" for k, v in ids.items() if k.startswith("Test profile"))  # not configured: unknown, not pass


# ------------------------------------------------------------------------------------------ discovery vs SCP visibility
def test_member_account_scp_denial_is_an_advisory_not_incomplete_discovery():
    lm = lab()
    clients = {n: client(n) for n in ("iam", "s3", "dynamodb", "lambda", "organizations")}
    stubs = {n: Stubber(c) for n, c in clients.items()}
    _stub_discovery(stubs["iam"], stubs["s3"], stubs["dynamodb"], stubs["lambda"], lm)
    stubs["organizations"].add_client_error("list_policies_for_target", "AccessDeniedException")
    for s in stubs.values():
        s.activate()
    from app.adapters.aws_discovery import AwsDiscovery

    env = AwsDiscovery(FakeSession(clients), lm, {}).discover()
    assert env.discovery_complete is True
    assert env.guardrail_visibility == "unavailable"  # never "no SCPs"
    assert env.advisories and not env.warnings
    assert any("SCP" in u for u in env.authorization_uncertainty())  # uncertainty kept for authorization conclusions


def test_snapshot_and_diff_keep_topology_complete_but_flag_guardrail_uncertainty(fixture_env):
    from app.core.graph_diff import graph_diff

    env, _ = fixture_env
    env = env.model_copy(deep=True)
    env.guardrail_visibility = "unavailable"
    env.advisories = ["Organization SCPs could not be read (AccessDeniedException)"]

    class Row:
        run_id, scenario_id, mode, incident_id = "r1", IDS[0], "aws", None

    captured = {}

    class DB:
        def add(self, snap):
            captured["snap"] = snap

        def flush(self):
            captured["snap"].id = 1

    from app.services.scenario_workspace import _snapshot

    _snapshot(DB(), Row(), "actual", {"nodes": [], "edges": []}, "rev", env=env)
    details = json.loads(captured["snap"].details_json)
    assert details["discovery_complete"] is True
    assert details["guardrail_visibility"] == "unavailable" and details["authorization_uncertainty"]
    d = graph_diff({"nodes": [], "edges": []}, {"nodes": [], "edges": []}, guardrail_visibility="unavailable")
    assert d["discovery_complete"] is True and d["guardrail_note"]


# ------------------------------------------------------------------------------------------ evidence revisions
def _incident(items, ids):
    from app.models import IncidentRow

    return IncidentRow(id=1, affected_identity="lab-reports-user", run_id=None,
                       evidence_json=json.dumps({"supporting_event_ids": ids, "evidence": items}))


def test_late_authorized_setup_record_does_not_change_material_evidence_but_new_threat_does():
    from app.services.scenario_workspace import audit_evidence_revision, evidence_revision

    attack = {"rule": "R04", "category": "critical_data_access", "event_id": "e1", "time": "t", "root": "lab-reports-user"}
    setup = {"rule": "R03", "category": "policy_deviation", "event_id": "setup-1", "time": "t", "root": "lab-reports-user",
             "authorized_actor": True}
    observed_change = {**setup, "event_id": "x-1", "authorized_actor": False}
    base = _incident([attack], ["e1"])
    with_setup = _incident([attack, setup], ["e1", "setup-1"])
    with_threat = _incident([attack, observed_change], ["e1", "x-1"])
    assert evidence_revision(base) == evidence_revision(with_setup)  # audit record: simulation stays valid
    assert audit_evidence_revision(base) != audit_evidence_revision(with_setup)  # ...but the history records it
    assert evidence_revision(base) != evidence_revision(with_threat)  # an unexpected policy change is material


def test_event_candidates_accept_persisted_controlled_setup_label():
    from app.services.scenario_workspace import _event_candidates

    class Row:
        run_id, mode = "r1", "aws"

    sc = {"affected_identity": "lab-reports-user"}
    t = utcnow()
    runs = [(Row(), sc, {"lab-reports-user"}, set(), t - timedelta(minutes=5), None)]
    data = {"actor_identity": "aegistwin-lab-operator", "target_identity": "lab-reports-user", "classification": "controlled_setup"}
    assert _event_candidates(data, t, runs)[0] == ["r1"]
    assert _event_candidates({**data, "classification": "observed"}, t, runs)[0] == []  # unexpected changes are not setup


# ------------------------------------------------------------------------------------------ attribution + snapshots
def test_attribution_prefers_original_matching_classification_before_stamping(client):
    from app.database import session_scope
    from app.models import EventRow, IncidentRow, ScenarioRunRow
    from app.services import scenario_workspace
    from app.services.runtime import get_runtime

    now = utcnow()
    with session_scope() as db:
        run = ScenarioRunRow(run_id="classification-test", scenario_id=IDS[0], status="WAITING_FOR_EVIDENCE",
                             active=True, archived=False, mode="aws")
        db.add(run)
        db.add(EventRow(event_id="classification-event", run_id=run.run_id, scenario_id=IDS[0], event_time=now,
                        received_at=now, event_source="s3.amazonaws.com", event_name="GetObject", outcome="success",
                        normalized_data_json="{}", data_source="live"))
        for scenario, score in [(IDS[1], 90), (IDS[0], 50)]:
            db.add(IncidentRow(title="test", scenario_id=scenario, affected_identity="lab-reports-user", severity="High",
                               severity_score=score, status="DETECTED", mode="aws", detected_at=now,
                               evidence_json=json.dumps({"scenario_id": scenario, "supporting_event_ids": ["classification-event"]}),
                               mitre_json="[]"))
        db.flush()
        scenario_workspace.attribute(db, run, scenario_workspace._scenario(get_runtime(), IDS[0]), new_event_ids=[])
        primary = db.get(IncidentRow, run.incident_id)
        assert json.loads(primary.evidence_json)["scenario_id"] == IDS[0]


def _scenario2_records(rt):
    from app.services.scenario_service import render_dataset

    records, _ = render_dataset(rt, "scenario_2")
    for r in records:
        r.pop("_aegis_exercise", None)  # live-style (untagged) records
    return records


def _activate_s2_in_past(c):
    from app.database import session_scope
    from app.models import ScenarioRunRow

    assert _run(c, IDS[1])[0].status_code == 200
    with session_scope() as db:
        row = db.query(ScenarioRunRow).filter(ScenarioRunRow.scenario_id == IDS[1]).one()
        row.created_at = row.created_at - timedelta(minutes=10)
        return row.run_id


def test_scenario2_role_session_events_attributed_in_the_same_ingestion(aws):  # noqa: F811
    from app.database import session_scope
    from app.models import EventRow
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime

    c, _ = aws
    run_id = _activate_s2_in_past(c)
    inc.ingest_records(get_runtime(), _scenario2_records(get_runtime()), "live")
    with session_scope() as db:
        role_events = db.query(EventRow).filter(EventRow.actor_identity == "lab-analytics-role").all()
        assert role_events and all(e.run_id == run_id for e in role_events)


def test_attack_snapshot_is_refreshed_immutably_when_material_evidence_arrives(aws):  # noqa: F811
    from app.database import session_scope
    from app.models import ScenarioSnapshotRow
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = aws
    run_id = _activate_s2_in_past(c)
    rt = get_runtime()
    with session_scope() as db:
        configured = db.query(ScenarioSnapshotRow).filter_by(run_id=run_id, stage="attack").one()
        configured_id, configured_graph = configured.id, configured.graph_json
        assert configured.evidence_revision is None
    w = c.get(f"/api/scenarios/{IDS[1]}/workspace").json()
    assert w["status"] == "WAITING_FOR_EVIDENCE" and w["incident"] is None
    assert "attack" in w["available_stages"]
    assert c.get(f"/api/scenarios/{IDS[1]}/graph?stage=attack&run_id={run_id}").json()["available"]
    records = _scenario2_records(rt)
    inc.ingest_records(rt, records[:2], "live")  # setup + AssumeRole: first detection
    with session_scope() as db:
        first = db.query(ScenarioSnapshotRow).filter_by(run_id=run_id, stage="attack").all()
        assert len(first) == 2
        assert first[0].id == configured_id and first[0].graph_json == configured_graph
        first_id, first_rev, first_graph = first[1].id, first[1].evidence_revision, first[1].graph_json
    inc.ingest_records(rt, records[2:], "live")  # downstream role-session reads arrive later
    with session_scope() as db:
        snaps = db.query(ScenarioSnapshotRow).filter_by(run_id=run_id, stage="attack").order_by(ScenarioSnapshotRow.id).all()
        assert len(snaps) == 3 and snaps[1].id == first_id
        assert snaps[1].evidence_revision == first_rev and snaps[1].graph_json == first_graph  # never overwritten
        assert snaps[2].evidence_revision != first_rev
        assert json.loads(snaps[2].details_json)["supersedes_snapshot_id"] == first_id
    on_ingest(rt)  # nothing new: no extra snapshot
    with session_scope() as db:
        assert db.query(ScenarioSnapshotRow).filter_by(run_id=run_id, stage="attack").count() == 3


def test_configured_snapshot_failure_keeps_the_applied_run_visible(aws, monkeypatch):  # noqa: F811
    from app.services import scenario_workspace

    c, adapter = aws
    def fail_capture(*args, **kwargs):
        raise RuntimeError("discovery snapshot failed")
    monkeypatch.setattr(scenario_workspace, "_capture_attack", fail_capture)
    response, _ = _run(c, IDS[0])
    assert response.status_code == 200, response.text
    run = response.json()["run"]
    assert run["status"] == "WAITING_FOR_EVIDENCE"
    assert any("snapshot unavailable" in note for note in run["notes"])
    assert adapter.mutations
    workspace = c.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert workspace["run_id"] == run["run_id"] and "attack" not in workspace["available_stages"]


# ------------------------------------------------------------------------------------------ lifecycle / activity / locking
def test_failed_controlled_activity_is_not_reported_as_executed():
    from app.services.scenario_service import classify_activity

    assert classify_activity([{"step": "a", "outcome": "ALLOWED"}])[0] == "EXECUTED"
    st, problems = classify_activity([{"step": "a", "outcome": "NO_TEST_CREDENTIALS"}, {"step": "b", "outcome": "ACCESS_DENIED"}])
    assert st == "ACTIVITY_FAILED" and {p["outcome"] for p in problems} == {"NO_TEST_CREDENTIALS", "ACCESS_DENIED"}
    assert all(p["recovery"] for p in problems)
    assert classify_activity([{"step": "a", "outcome": "ALLOWED"}, {"step": "b", "outcome": "INVALID_CREDENTIAL"}])[0] == "ACTIVITY_PARTIAL"
    assert classify_activity([])[0] == "ACTIVITY_FAILED"


def test_activity_completion_requires_all_and_only_predefined_steps():
    from app.services.scenario_service import classify_activity, expected_activity_specs, expected_activity_steps

    sc = {"aws_activity": [{"identity": "reports", "call": "assume_role_then_get_item", "role": "lab-analytics-role", "customer_ids": ["CUST001", "CUST002"]}]}
    expected = expected_activity_steps(sc)
    assert expected == ["AssumeRole", "GetItem CUST001 (role session)", "GetItem CUST002 (role session)"]
    specs = expected_activity_specs(sc)
    assert specs[0]["actor_identity"] == "lab-reports-user" and specs[0]["event_source"] == "sts.amazonaws.com"
    assert specs[1]["actor_identity"] == "lab-analytics-role" and specs[1]["event_source"] == "dynamodb.amazonaws.com"
    complete = [{"step": step, "outcome": "ALLOWED"} for step in expected]
    assert classify_activity(complete, expected)[0] == "EXECUTED"
    status, problems = classify_activity(complete[:1], expected)
    assert status == "ACTIVITY_PARTIAL" and set(problems[0]["steps"]) == set(expected[1:])
    status, problems = classify_activity(complete + [complete[0]], expected)
    assert status == "ACTIVITY_PARTIAL" and problems[0]["unexpected_steps"] == ["AssumeRole"]
    sc["aws_activity"][0]["call"] = "unknown"
    with pytest.raises(ValueError, match="unsupported"):
        expected_activity_steps(sc)


def test_all_canonical_scenarios_have_explicit_activity_steps(settings):
    from app.core.scenario_registry import get_registry
    from app.services.scenario_service import expected_activity_steps

    for sc in get_registry(settings.fixture_dir).all():
        assert expected_activity_steps(sc)


def test_invalid_activity_definition_stops_before_setup_mutation(client, settings, monkeypatch):
    from fakes import RecordingAwsLikeAdapter
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import Runtime

    settings.mode, settings.dry_run, settings.allowed_account_id = "aws", False, "111122223333"
    adapter = RecordingAwsLikeAdapter(settings)
    rt = Runtime(settings, adapter)
    original = scenario_service._get(rt, IDS[0]).copy()
    original["aws_activity"] = [{"identity": "reports", "call": "not_supported"}]
    monkeypatch.setattr(scenario_service, "_get", lambda *_: original)
    result = scenario_service.run(rt, IDS[0], ScenarioRunRequest(approved_by="test", acknowledge=True),
                                  run_id="invalid-activity", preconsumed=True)
    assert result["status"] == "SETUP_FAILED" and result["partially_applied"] is False
    assert not adapter.mutations


def test_missing_setup_results_do_not_start_controlled_activity(client, settings, monkeypatch):
    from fakes import RecordingAwsLikeAdapter
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import Runtime

    settings.mode, settings.dry_run, settings.allowed_account_id = "aws", False, "111122223333"
    adapter = RecordingAwsLikeAdapter(settings)
    monkeypatch.setattr(adapter, "apply_changes", lambda *_args, **_kwargs: [])
    result = scenario_service.run(Runtime(settings, adapter), IDS[0], ScenarioRunRequest(approved_by="test", acknowledge=True),
                                  run_id="missing-setup-results", preconsumed=True)
    assert result["status"] == "SETUP_FAILED" and result["partially_applied"] == "unknown"
    assert not result.get("activity_results")


def test_live_setup_captures_configured_snapshot_before_activity(client, settings, monkeypatch):
    import sys
    from types import SimpleNamespace
    from app.database import session_scope
    from app.models import ScenarioRunRow, ScenarioSnapshotRow
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import get_runtime

    rt = get_runtime()
    settings.mode, settings.dry_run = "aws", False
    monkeypatch.setattr(rt.adapter, "test_session", lambda *_: object(), raising=False)
    with session_scope() as db:
        db.add(ScenarioRunRow(environment_id=rt.settings.environment_id, run_id="snapshot-before-activity", scenario_id=IDS[0], status="SETTING_UP", active=True,
                              archived=False, mode="aws"))
    def activity(*_args):
        with session_scope() as db:
            snapshot = db.query(ScenarioSnapshotRow).filter_by(run_id="snapshot-before-activity", stage="attack").first()
            assert snapshot is not None
            assert db.query(ScenarioRunRow).filter_by(run_id="snapshot-before-activity").one().incident_id is None
        return {"results": [{"step": f"GetObject documents/customer00{i}.json", "outcome": "ALLOWED",
                             "request_id": f"request-{i}"} for i in (1, 2)], "issued_sessions": []}
    monkeypatch.setitem(sys.modules, "scenarios", SimpleNamespace(run_activity=activity))
    result = scenario_service.run(rt, IDS[0], ScenarioRunRequest(approved_by="test", acknowledge=True),
                                  run_id="snapshot-before-activity", preconsumed=True)
    assert result["status"] == "EXECUTED"
    assert all(r["event_source"] == "s3.amazonaws.com" and r["actor_identity"] == "lab-reports-user"
               for r in result["activity_results"])


def test_activity_failure_moves_run_to_failed_with_recovery(aws, monkeypatch):  # noqa: F811
    from app.services import scenario_service

    c, _ = aws

    def failing_run(rt, scenario_id, req, run_id=None, preconsumed=False):
        sc = scenario_service._get(rt, scenario_id)
        results = rt.adapter.apply_changes(scenario_service._ops(rt, sc), dry_run=False)
        status, problems = scenario_service.classify_activity([{"step": "GetObject", "outcome": "NO_TEST_CREDENTIALS"}])
        return {"scenario_id": scenario_id, "mode": "aws", "status": status, "setup_results": results,
                "activity_results": [], "activity_problems": problems}
    monkeypatch.setattr(scenario_service, "run", failing_run)
    r, _ = _run(c, IDS[0])
    body = r.json()
    assert body["status"] == "ACTIVITY_FAILED" and body["run"]["status"] == "FAILED"
    assert body["run"]["recovery_required"] is True  # never left SETTING_UP, never "executed"


def test_live_preconditions_block_activation_before_any_change(aws, monkeypatch):  # noqa: F811
    c, adapter = aws
    p = c.post(f"/api/scenarios/{IDS[0]}/preview").json()
    adapter.validate_operator = lambda max_age=0: {"status": "FAIL", "detail": "caller x is not an authorized operator"}
    before = len(adapter.mutations)
    r = c.post(f"/api/scenarios/{IDS[0]}/run", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True})
    assert r.status_code == 412 and r.json()["error"]["code"] == "preconditions_failed"
    assert r.json()["error"]["details"]["changes_made"] is False
    assert len(adapter.mutations) == before  # nothing restored, archived or applied


def test_exclusive_operations_do_not_hold_the_runtime_lock():
    from types import SimpleNamespace

    from app.errors import ServiceError
    from app.services.runtime import Runtime

    rt = Runtime(SimpleNamespace(is_fixture=True), SimpleNamespace(lab=None))
    rt.operation_wait_seconds = 0.1
    inside, release, errors = threading.Event(), threading.Event(), []

    def long_op():
        with rt.exclusive("reset"):
            with rt.exclusive("nested verification"):  # re-entrant for the owner
                inside.set()
                release.wait(5)

    t = threading.Thread(target=long_op)
    t.start()
    assert inside.wait(5)
    assert rt.lock.acquire(timeout=1)  # ingestion/cache lock is free during the long operation
    rt.lock.release()
    try:
        with rt.exclusive("second reset"):
            pass
    except ServiceError as exc:
        errors.append(exc)
    release.set()
    t.join(5)
    assert errors and errors[0].code == "operation_in_progress"
    with rt.exclusive("after"):  # released afterwards
        pass


# ------------------------------------------------------------------------------------------ CloudTrail timing / windows
def test_revoke_cutoff_rounds_up_so_same_second_sessions_are_denied():
    from app.core.changes import revoke_sessions_statement
    from app.core.permissions import DENY, evaluate
    from app.schemas import Policy

    cutoff = datetime(2026, 12, 9, 10, 0, 0, 700000, tzinfo=timezone.utc)
    st = revoke_sessions_statement(cutoff)
    assert st["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-12-09T10:00:01Z"
    p = Policy(name="r", document={"Statement": [st, {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*"}]})
    issued_same_second = {"token_issue_time": datetime(2026, 12, 9, 10, 0, 0, 200000, tzinfo=timezone.utc)}
    assert evaluate([p], "dynamodb:GetItem", "arn:x", issued_same_second).result == DENY
    whole = revoke_sessions_statement(datetime(2026, 12, 9, 10, 0, 0, tzinfo=timezone.utc))
    assert whole["Condition"]["DateLessThan"]["aws:TokenIssueTime"] == "2026-12-09T10:00:00Z"  # unchanged for whole seconds


def test_verification_window_is_second_aligned_and_exact(client):
    from app.core.threat_intelligence import DetectionContext, _match_operation
    from app.database import session_scope
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime

    specs = [{"kind": "s3_get", "principal": "lab-reports-user", "resource": "aegis-sensitive-data", "key": "documents/customer001.json"}]
    with session_scope() as db:
        op_id = inc.open_verification_window(db, "t", specs)
    inc._close_operation_window(op_id)
    with session_scope() as db:
        ops = inc.operation_contexts(db)
    probe_time = utcnow().replace(microsecond=0)  # CloudTrail truncates the probe's sub-second time
    ctx = DetectionContext(get_runtime().lab, operations=ops)
    probe = {"event_time": probe_time.isoformat(), "actor_identity": "lab-reports-user", "event_name": "GetObject",
             "target_resources": ["aegis-sensitive-data"], "object_key": "documents/customer001.json", "data_source": "live"}
    assert _match_operation(probe, ctx)["kind"] == "verification"
    other = {**probe, "object_key": "documents/customer004.json"}  # not a probe: stays observed
    assert _match_operation(other, ctx) is None


def test_reset_verification_records_a_window_for_its_probes(client):
    from app.database import session_scope
    from app.models import OperationRow
    from conftest import reset_lab

    reset_lab(client)
    with session_scope() as db:
        rows = db.query(OperationRow).filter(OperationRow.kind == "verification", OperationRow.reference == "lab-reset").all()
        assert rows
        match = json.loads(rows[-1].details_json)["match"]
    assert {"actor_identity": "lab-reports-user", "event_name": "GetObject", "target_resources": ["aegis-report-assets"],
            "object_key": "reports/report-2026-01.csv"} in match
    assert any(m["event_name"] == "Invoke" and m["actor_identity"] == "lab-document-user" for m in match)


def test_dry_run_records_no_operation_match_window(aws):  # noqa: F811
    from app.database import session_scope
    from app.models import OperationRow
    from app.services.lab_reset import apply_restoration
    from app.services.runtime import get_runtime

    c, _ = aws
    rt = get_runtime()
    rt.settings.dry_run = True
    p = c.post("/api/lab/reset/preview", json={}).json()
    r = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "dry_run_blocked"
    # Even direct dry restoration records no match window
    apply_restoration(rt, rt.environment(), [], "t", dry=True)
    with session_scope() as db:
        row = db.query(OperationRow).filter(OperationRow.kind == "reset").order_by(OperationRow.id.desc()).first()
        assert row is None or json.loads(row.details_json)["match"] == []


# ------------------------------------------------------------------------------------------ CloudTrail S3 poller
def _gz(records):
    return gzip.compress(json.dumps({"Records": records}).encode())


def _ct_key(day_prefix, hhmm, suffix):
    return f"{day_prefix}{ACCT}_CloudTrail_us-east-1_20261203T{hhmm}Z_{suffix}.json.gz"


def test_poller_checkpoint_resume_overlap_and_failure_safety():
    s3 = client("s3")
    fixed = lambda: datetime(2026, 12, 3, 10, 30, tzinfo=timezone.utc)  # noqa: E731
    today = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/03/"
    yesterday = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/02/"
    k1, k2 = _ct_key(today, "1000", "bbb"), _ct_key(today, "1005", "ccc")
    late = _ct_key(today, "1000", "aaa")  # delivered later, same minute, sorts BEFORE k1
    saved, handled, fail = [], [], {"on": None}

    def handle(records):
        if fail["on"] and records[0]["eventID"] == fail["on"]:
            raise RuntimeError("temporary database failure")
        handled.extend(r["eventID"] for r in records)

    def body(eid):
        b = _gz([{"eventSource": "iam.amazonaws.com", "eventID": eid, "eventName": "PutUserPolicy"}])
        return {"Body": StreamingBody(io.BytesIO(b), len(b))}

    nb = lambda: datetime(2026, 12, 3, 9, 0, tzinfo=timezone.utc)  # noqa: E731
    p = CloudTrailLogPoller(s3, "bkt", ACCT, ["us-east-1"], handle, {}, now=fixed, save_checkpoint=saved.append, not_before=nb)
    lm = datetime(2026, 12, 3, 10, 6, tzinfo=timezone.utc)
    with Stubber(s3) as st:
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False}, {"Bucket": "bkt", "Prefix": yesterday})
        st.add_response("list_objects_v2", {"Contents": [{"Key": k1, "LastModified": lm}, {"Key": k2, "LastModified": lm}],
                                            "IsTruncated": False}, {"Bucket": "bkt", "Prefix": today})
        st.add_response("get_object", body("e1"), {"Bucket": "bkt", "Key": k1})
        fail["on"] = "e2"
        st.add_response("get_object", body("e2"), {"Bucket": "bkt", "Key": k2})
        with pytest.raises(RuntimeError):
            p.poll_once()
        assert saved and saved[-1]["last_key"][today] == k1 and k2 not in saved[-1]["processed"]  # failed file not checkpointed
        st.assert_no_pending_responses()

    # restart from the durable checkpoint: resumes with an overlap window, skips processed keys, reads the late file
    s3b = client("s3")
    p2 = CloudTrailLogPoller(s3b, "bkt", ACCT, ["us-east-1"], handle, {}, now=fixed, load_checkpoint=lambda: saved[-1],
                             save_checkpoint=saved.append, not_before=nb)
    fail["on"] = None
    with Stubber(s3b) as st:
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False}, {"Bucket": "bkt", "Prefix": yesterday})
        st.add_response("list_objects_v2", {"Contents": [{"Key": late, "LastModified": lm}, {"Key": k1, "LastModified": lm},
                                                         {"Key": k2, "LastModified": lm}], "IsTruncated": False},
                        {"Bucket": "bkt", "Prefix": today, "StartAfter": f"{today}{ACCT}_CloudTrail_us-east-1_20261203T0945Z"})
        st.add_response("get_object", body("late"), {"Bucket": "bkt", "Key": late})
        st.add_response("get_object", body("e2"), {"Bucket": "bkt", "Key": k2})
        assert p2.poll_once() == 2
        st.assert_no_pending_responses()  # k1 was not downloaded again
    assert handled == ["e1", "late", "e2"]


def test_poller_skips_history_before_monitoring_start_without_downloading():
    s3 = client("s3")
    fixed = lambda: datetime(2026, 12, 3, 10, 30, tzinfo=timezone.utc)  # noqa: E731
    today = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/03/"
    yesterday = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/02/"
    old = _ct_key(today, "0100", "old")
    p = CloudTrailLogPoller(s3, "bkt", ACCT, ["us-east-1"], lambda r: None, {}, now=fixed,
                            not_before=lambda: datetime(2026, 12, 3, 10, 0, tzinfo=timezone.utc))
    with Stubber(s3) as st:
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False}, {"Bucket": "bkt", "Prefix": yesterday})
        st.add_response("list_objects_v2", {"Contents": [{"Key": old, "LastModified": datetime(2026, 12, 3, 1, 5, tzinfo=timezone.utc)}],
                                            "IsTruncated": False}, {"Bucket": "bkt", "Prefix": today})
        assert p.poll_once() == 0
        st.assert_no_pending_responses()  # no get_object for pre-start history
