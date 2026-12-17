"""Mocked GCP mode regressions; no network or cloud credentials."""
import json
import threading
from datetime import timedelta
import pytest
from app.core.lab_model import utcnow
from test_v3_safety import IDS, _run, gcp_recording  # fixture-backed GCP adapter
from test_live_evidence_observation import gcp  # noqa: F401


def test_logging_poller_excludes_pre_monitoring_history():
    from datetime import datetime, timedelta, timezone
    from app.adapters.gcp_events import CloudLoggingPoller
    from test_gcp_logging_pagination import LoggingClient

    client = LoggingClient()
    started = datetime.now(timezone.utc) - timedelta(minutes=2)
    poller = CloudLoggingPoller(logging_client=client, project_id="lab", on_records=lambda records: None,
                                monitor_state={}, not_before=lambda: started)
    assert poller.poll_once() == 1
    assert started.isoformat() in client.calls[0]["filter_"]


def test_invalid_controlled_activity_fails_before_mutating_gcp(gcp, monkeypatch):
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import get_runtime

    _, adapter = gcp
    rt = get_runtime()
    original = scenario_service._get(rt, IDS[0]).copy()
    original["controlled_activity"] = [{"identity": "reports", "call": "unsupported"}]
    monkeypatch.setattr(scenario_service, "_get", lambda *_: original)
    result = scenario_service.run(rt, IDS[0], ScenarioRunRequest(approved_by="test", acknowledge=True),
                                  run_id="invalid-activity", preconsumed=True)
    assert result["status"] == "SETUP_FAILED" and not adapter.mutations
    assert "invalid controlled_activity" in result["error"]


def test_configured_attack_snapshot_exists_before_live_activity(gcp, monkeypatch):
    import sys
    from types import SimpleNamespace
    from app.database import session_scope
    from app.models import ScenarioRunRow, ScenarioSnapshotRow
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import get_runtime

    rt = get_runtime()
    with session_scope() as db:
        db.add(ScenarioRunRow(environment_id=rt.settings.environment_id, run_id="snapshot-before-activity",
                              scenario_id=IDS[0], status="SETTING_UP", active=True, archived=False, mode="gcp"))
    expected = scenario_service.expected_activity_steps(scenario_service._get(rt, IDS[0]))
    def activity(*args, **kwargs):
        with session_scope() as db:
            assert db.query(ScenarioSnapshotRow).filter_by(run_id="snapshot-before-activity", stage="attack").first()
            assert db.query(ScenarioRunRow).filter_by(run_id="snapshot-before-activity").one().incident_id is None
        return {"results": [{"step": step, "outcome": "ALLOWED", "request_id": f"request-{i}"}
                            for i, step in enumerate(expected)], "issued_sessions": []}
    monkeypatch.setitem(sys.modules, "scenarios", SimpleNamespace(run_activity=activity))
    result = scenario_service.run(rt, IDS[0], ScenarioRunRequest(approved_by="test", acknowledge=True),
                                  run_id="snapshot-before-activity", preconsumed=True)
    assert result["status"] == "EXECUTED"
    assert all(item["service_name"] == "storage.googleapis.com" and item["actor_identity"] == "reports"
               for item in result["activity_results"])

def test_snapshot_and_diff_keep_topology_complete_but_flag_guardrail_uncertainty(fixture_env):
    from app.core.graph_diff import graph_diff

    env, _ = fixture_env
    env = env.model_copy(deep=True)
    env.guardrail_visibility = "unavailable"
    env.advisories = ["Organization guardrails could not be read (AccessDeniedException)"]

    class Row:
        run_id, scenario_id, mode, incident_id = "r1", IDS[0], "gcp", None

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


def test_attribution_prefers_original_matching_classification_before_stamping(client):
    from app.database import session_scope
    from app.models import EventRow, IncidentRow, ScenarioRunRow
    from app.services import scenario_workspace
    from app.services.runtime import get_runtime

    now = utcnow()
    with session_scope() as db:
        run = ScenarioRunRow(run_id="classification-test", scenario_id=IDS[0], status="WAITING_FOR_EVIDENCE",
                             active=True, archived=False, mode="gcp")
        db.add(run)
        db.add(EventRow(event_id="classification-event", run_id=run.run_id, scenario_id=IDS[0], event_time=now,
                        received_at=now, event_source="storage.googleapis.com", event_name="storage.objects.get", outcome="success",
                        normalized_data_json="{}", data_source="live"))
        for scenario, score in [(IDS[1], 90), (IDS[0], 50)]:
            db.add(IncidentRow(title="test", scenario_id=scenario, affected_identity="reports", severity="High",
                               severity_score=score, status="DETECTED", mode="gcp", detected_at=now,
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


def test_scenario2_role_session_events_attributed_in_the_same_ingestion(gcp_recording):  # noqa: F811
    from app.database import session_scope
    from app.models import EventRow
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime

    c, _ = gcp_recording
    run_id = _activate_s2_in_past(c)
    inc.ingest_records(get_runtime(), _scenario2_records(get_runtime()), "live")
    with session_scope() as db:
        role_events = db.query(EventRow).filter(EventRow.actor_identity == "analytics").all()
        assert role_events and all(e.run_id == run_id for e in role_events)


def test_attack_snapshot_is_refreshed_immutably_when_material_evidence_arrives(gcp_recording):  # noqa: F811
    from app.database import session_scope
    from app.models import ScenarioSnapshotRow
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = gcp_recording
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


def test_configured_snapshot_failure_keeps_the_applied_run_visible(gcp_recording, monkeypatch):  # noqa: F811
    from app.services import scenario_workspace

    c, adapter = gcp_recording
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


def test_failed_controlled_activity_is_not_reported_as_executed():
    from app.services.scenario_service import classify_activity

    assert classify_activity([{"step": "a", "outcome": "ALLOWED"}])[0] == "EXECUTED"
    st, problems = classify_activity([{"step": "a", "outcome": "NO_TEST_CREDENTIALS"}, {"step": "b", "outcome": "ACCESS_DENIED"}])
    assert st == "ACTIVITY_FAILED" and {p["outcome"] for p in problems} == {"NO_TEST_CREDENTIALS", "ACCESS_DENIED"}
    assert all(p["recovery"] for p in problems)
    assert classify_activity([{"step": "a", "outcome": "ALLOWED"}, {"step": "b", "outcome": "INVALID_CREDENTIAL"}])[0] == "ACTIVITY_PARTIAL"
    assert classify_activity([])[0] == "ACTIVITY_FAILED"


def test_all_canonical_scenarios_have_explicit_activity_steps(settings):
    from app.core.scenario_registry import get_registry
    from app.services.scenario_service import expected_activity_steps

    for sc in get_registry(settings.fixture_dir).all():
        assert expected_activity_steps(sc)


def test_activity_failure_moves_run_to_failed_with_recovery(gcp_recording, monkeypatch):  # noqa: F811
    from app.services import scenario_service

    c, _ = gcp_recording

    def failing_run(rt, scenario_id, req, run_id=None, preconsumed=False):
        sc = scenario_service._get(rt, scenario_id)
        results = rt.adapter.apply_changes(scenario_service._ops(rt, sc), dry_run=False)
        status, problems = scenario_service.classify_activity([{"step": "storage.objects.get", "outcome": "NO_TEST_CREDENTIALS"}])
        return {"scenario_id": scenario_id, "mode": "gcp", "status": status, "setup_results": results,
                "activity_results": [], "activity_problems": problems}
    monkeypatch.setattr(scenario_service, "run", failing_run)
    r, _ = _run(c, IDS[0])
    body = r.json()
    assert body["status"] == "ACTIVITY_FAILED" and body["run"]["status"] == "FAILED"
    assert body["run"]["recovery_required"] is True  # never left SETTING_UP, never "executed"


def test_live_preconditions_block_activation_before_any_change(gcp_recording, monkeypatch):  # noqa: F811
    c, adapter = gcp_recording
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


def test_verification_window_is_second_aligned_and_exact(client):
    from app.core.threat_intelligence import DetectionContext, _match_operation
    from app.database import session_scope
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime

    specs = [{"kind": "gcs_get", "principal": "reports", "resource": "sensitive-bucket", "key": "documents/customer001.json"}]
    with session_scope() as db:
        op_id = inc.open_verification_window(db, "t", specs)
    inc._close_operation_window(op_id)
    with session_scope() as db:
        ops = inc.operation_contexts(db)
    probe_time = utcnow().replace(microsecond=0)  # CloudTrail truncates the probe's sub-second time
    ctx = DetectionContext(get_runtime().lab, operations=ops)
    probe = {"event_time": probe_time.isoformat(), "actor_identity": "reports", "event_name": "storage.objects.get",
             "target_resources": ["sensitive-bucket"], "object_key": "documents/customer001.json", "data_source": "live"}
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
    assert {"actor_identity": "reports", "event_name": "storage.objects.get", "target_resources": ["report-bucket"],
            "object_key": "reports/report-2026-01.csv"} in match
    assert any(m["event_name"] == "run.routes.invoke" and m["actor_identity"] == "document-caller" for m in match)


def test_dry_run_records_no_operation_match_window(gcp_recording):  # noqa: F811
    from app.database import session_scope
    from app.models import OperationRow
    from app.services.lab_reset import apply_restoration
    from app.services.runtime import get_runtime

    c, _ = gcp_recording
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
