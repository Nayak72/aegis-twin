"""V3 corrective regressions: frozen activation/reset plans and operation recovery.

The GCP adapter is fixture-backed and records mutations; it never calls a live cloud.
"""
import json
import time
from datetime import timedelta

import pytest
from test_phase7_mocked_gcp_e2e import ScriptedGcpWorkflowAdapter, _gcp_settings
from fastapi.testclient import TestClient

IDS = ["excessive_storage_access", "risky_service_account_impersonation", "unauthorized_cloud_run_invocation", "abnormal_data_collection"]


@pytest.fixture
def gcp_recording(settings, monkeypatch, tmp_path):
    """Mocked GCP app with a recording adapter and authenticated operator session."""
    from app.main import create_app
    from app.services import auth_service, scenario_service

    auth_service.clear_rate_limits_for_tests()
    vars(settings).update(vars(_gcp_settings(tmp_path)))
    settings.operator_secret = "test-operator-secret"
    settings.verification_retries, settings.verification_backoff_seconds = 0, 0  # mocked probes: no propagation waits
    adapter = ScriptedGcpWorkflowAdapter(settings)

    def fake_run(rt, scenario_id, req, run_id=None, preconsumed=False):
        sc = scenario_service._get(rt, scenario_id)
        results = rt.adapter.apply_changes(scenario_service._ops(rt, sc), dry_run=False)
        rt.environment(fresh=True)
        return {"scenario_id": scenario_id, "mode": "gcp", "status": "EXECUTED", "setup_results": results, "activity_results": []}
    monkeypatch.setattr(scenario_service, "run", fake_run)
    with TestClient(create_app(settings, adapter=adapter), headers={"X-AegisTwin-Client": "t"}) as c:
        login = c.post("/api/auth/login", json={"operator_name": "test-op", "secret": "test-operator-secret"})
        assert login.status_code == 200
        c.headers["X-AegisTwin-CSRF"] = login.json()["csrf_token"]
        yield c, adapter


def _known_session(role="analytics", minutes=60, sid="sess-known-1"):
    """Record a controlled impersonation session in scenario evidence (metadata only)."""
    from app.core.lab_model import utcnow
    from app.database import session_scope
    from app.models import IncidentRow
    from app.services.runtime import get_runtime

    now = utcnow()
    with session_scope() as db:
        db.add(IncidentRow(environment_id=get_runtime().settings.environment_id, title="t", scenario_id=IDS[1], run_id="evidence-run", affected_identity="reports", severity="High",
                           severity_score=60, status="DETECTED", mode="gcp", detected_at=now, mitre_json="[]", analysis_json="{}",
                           evidence_json=json.dumps({"supporting_event_ids": [], "sessions": [{
                               "id": sid, "target_service_account": role, "source_identity": "reports", "issued_at": (now - timedelta(minutes=1)).isoformat(),
                               "expires_at": (now + timedelta(minutes=minutes)).isoformat()}]})))


def _run(c, sid, preview=None):
    p = preview or c.post(f"/api/scenarios/{sid}/preview").json()
    return c.post(f"/api/scenarios/{sid}/run", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}), p


# ------------------------------------------------------------------------------------------ frozen activation digest
def test_activation_plan_digest_is_time_independent():
    from app.core.changes import apply_ops  # noqa: F401  (import check)
    from app.core.lab_model import utcnow
    from app.schemas import ImpersonationSession
    from app.services.lab_reset import ops_digest, restoration_plan
    from conftest import ROOT  # noqa: F401
    import json as _j
    from app.core.lab_model import fixture_lab_map
    from app.schemas import Environment

    fx = ROOT / "data" / "fixtures"
    lab = fixture_lab_map(fx)
    env = Environment(**_j.loads((fx / "baseline.json").read_text())["environment"])
    now = utcnow()
    s = ImpersonationSession(id="x", target_service_account="analytics", source_identity="reports", issued_at=now - timedelta(minutes=1),
                    expires_at=now + timedelta(hours=1))
    cutoff = now
    a, _ = restoration_plan(env, lab, True, [s], now=now, cutoff=cutoff)
    b, _ = restoration_plan(env, lab, True, [s], now=now + timedelta(seconds=5), cutoff=cutoff)
    assert a and ops_digest(a) == ops_digest(b)  # same frozen cutoff -> same digest, whatever the wall clock


def test_preview_and_execution_separated_by_time(gcp_recording):
    c, adapter = gcp_recording
    _known_session()  # forces temporary service-account protection into the plan
    p = c.post(f"/api/scenarios/{IDS[0]}/preview").json()
    assert any(o["op"] == "set_service_account_enabled" and o["target"] == "analytics" for o in p["baseline_restoration"])
    time.sleep(1.2)
    r, _ = _run(c, IDS[0], p)
    assert r.status_code == 200, r.text
    from app.database import session_scope
    from app.models import ScenarioRunRow
    with session_scope() as db:
        run = db.query(ScenarioRunRow).filter_by(run_id=r.json()["run_id"]).one()
        assert json.loads(run.details_json)["activity_status"] == "EXECUTED"
    applied = [m for m in adapter.mutations if m.op == "set_service_account_enabled" and m.target == "analytics"]
    stored = next(o for o in p["baseline_restoration"] if o["op"] == "set_service_account_enabled" and o["target"] == "analytics")
    assert applied and applied[0].enabled is False and stored["after"] == {"disabled": True}


def test_new_session_invalidates_activation_preview(gcp_recording):
    c, _ = gcp_recording
    p = c.post(f"/api/scenarios/{IDS[0]}/preview").json()
    _known_session(sid="sess-new")  # issued after the preview
    r, _ = _run(c, IDS[0], p)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_preview" and "credential" in r.json()["error"]["message"]


def test_active_run_change_invalidates_preview(gcp_recording):
    c, _ = gcp_recording
    p = c.post(f"/api/scenarios/{IDS[2]}/preview").json()
    assert _run(c, IDS[0])[0].status_code == 200  # another activation changes the active run
    r, _ = _run(c, IDS[2], p)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_preview"


def test_unknown_guardrails_block_activation_before_any_mutation(gcp_recording, monkeypatch):
    c, adapter = gcp_recording
    discover = adapter.discover
    def uncertain():
        env = discover()
        env.guardrail_visibility = "unavailable"
        env.advisories = ["Organization guardrails unavailable"]
        return env
    monkeypatch.setattr(adapter, "discover", uncertain)
    preview = c.post(f"/api/scenarios/{IDS[0]}/preview").json()
    response, _ = _run(c, IDS[0], preview)
    assert response.status_code == 412 and response.json()["error"]["code"] == "authorization_guardrails_unknown"
    assert response.json()["error"]["details"]["changes_made"] is False
    assert not adapter.mutations and c.get("/api/scenarios/active").json()["active"] is None


def test_expired_activation_preview(gcp_recording):
    from app.core.lab_model import utcnow
    from app.database import session_scope
    from app.models import OperationRow

    c, _ = gcp_recording
    p = c.post(f"/api/scenarios/{IDS[0]}/preview").json()
    with session_scope() as db:
        for row in db.query(OperationRow).filter(OperationRow.kind == "scenario_activation").all():
            d = json.loads(row.details_json)
            d["expires_at"] = (utcnow() - timedelta(seconds=1)).isoformat()
            row.details_json = json.dumps(d)
    r, _ = _run(c, IDS[0], p)
    assert r.status_code == 403 and r.json()["error"]["code"] == "approval_expired"


def test_dry_run_preserves_active_run(gcp_recording, settings):
    c, adapter = gcp_recording
    first, _ = _run(c, IDS[0])
    assert first.status_code == 200
    settings.dry_run = True
    n = len(adapter.mutations)
    r, _ = _run(c, IDS[1])
    assert r.json()["status"] == "DRY_RUN" and r.json()["run_id"] is None
    assert len(adapter.mutations) == n
    assert c.get("/api/scenarios/active").json()["active"]["run_id"] == first.json()["run_id"]


def test_failed_restoration_prevents_setup(gcp_recording):
    c, adapter = gcp_recording
    assert _run(c, IDS[0])[0].status_code == 200
    p = c.post(f"/api/scenarios/{IDS[2]}/preview").json()
    assert p["baseline_restoration"]
    adapter.fail_after = 0  # every mutation fails from now on
    r, _ = _run(c, IDS[2], p)
    assert r.status_code == 409 and r.json()["error"]["code"] == "baseline_restoration_failed"
    assert c.get("/api/scenarios/active").json()["active"]["scenario_id"] == IDS[0]
    assert c.get(f"/api/scenarios/{IDS[0]}/workspace").json()["recovery"]["required"]


def test_missing_restoration_results_block_next_scenario(gcp_recording, monkeypatch):
    c, adapter = gcp_recording
    assert _run(c, IDS[0])[0].status_code == 200
    preview = c.post(f"/api/scenarios/{IDS[2]}/preview").json()
    assert preview["baseline_restoration"]
    monkeypatch.setattr(adapter, "apply_changes", lambda *_args, **_kwargs: [])
    response, _ = _run(c, IDS[2], preview)
    assert response.status_code == 409 and response.json()["error"]["code"] == "baseline_restoration_failed"
    assert c.get("/api/scenarios/active").json()["active"]["scenario_id"] == IDS[0]


# ------------------------------------------------------------------------------------------ reset plan binding
def test_reset_executes_exactly_the_approved_operations(gcp_recording):
    c, adapter = gcp_recording
    _run(c, IDS[0])
    _known_session()
    p = c.post("/api/lab/reset/preview", json={}).json()
    time.sleep(1.2)
    n = len(adapter.mutations)
    r = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    done = adapter.mutations[n:]
    assert [(m.op, m.target, m.role, m.member) for m in done] == [(o["op"], o["target"], o["role"], o["member"]) for o in p["operations"]]
    assert r["op_digest"] == p["op_digest"]


def test_reset_preview_invalidated_by_new_session_and_active_run(gcp_recording):
    c, _ = gcp_recording
    _run(c, IDS[0])
    p = c.post("/api/lab/reset/preview", json={}).json()
    _known_session(sid="late-session")
    r = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True})
    assert r.status_code == 409 and "credential" in r.json()["error"]["message"]
    p2 = c.post("/api/lab/reset/preview", json={}).json()
    _run(c, IDS[2])
    r2 = c.post("/api/lab/reset", json={"operation_token": p2["operation_token"], "approved_by": "t", "acknowledge": True})
    assert r2.status_code == 409  # active run (and environment) changed since the reset preview


# ------------------------------------------------------------------------------------------ actual vs model verification
def test_reset_without_live_probes_is_restored_unverified(gcp_recording, monkeypatch):
    from app.adapters.fixture import ProbeResult

    c, adapter = gcp_recording
    _run(c, IDS[0])
    monkeypatch.setattr(adapter, "probe", lambda spec: ProbeResult("NO_TEST_CREDENTIALS", "no designated profile", source="test"))
    p = c.post("/api/lab/reset/preview", json={}).json()
    r = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["configuration_restored"] == "PASS" and r["model_verified"] is True
    assert r["actual_service_availability"] == "UNKNOWN" and r["baseline_verified"] is False
    assert r["status"] == "RESTORED_UNVERIFIED"
    assert any("actual verification unavailable" in w.lower() for w in r["warnings"])
    hist = c.get(f"/api/scenarios/{IDS[0]}/history").json()[0]
    assert hist["archived"]
    rep = c.get(f"/api/scenarios/{IDS[0]}/report?run_id={hist['run_id']}").json()
    assert "verification incomplete" in (rep["sections"]["rollback_reset"]["archive_reason"] or "")


def test_baseline_cannot_be_verified_with_unknown_organization_guardrails(fixture_env):
    from app.services.lab_reset import verify_reset

    env, lab = fixture_env
    env.mode = "gcp"
    env.guardrail_visibility = "unavailable"
    env.advisories = ["Organization policies are not visible"]
    actual = {"service_status": "PASS", "session_status": "NOT_APPLICABLE", "method": "live test probes"}
    result = verify_reset(env, lab, True, [], actual=actual, fixture=False)
    assert result["configuration_restored"] == "PASS" and result["actual_service_availability"] == "PASS"
    assert result["guardrail_status"] == "UNKNOWN" and result["baseline_verified"] is False
    assert result["authorization_uncertainty"] and any("guardrail" in w.lower() for w in result["warnings"])


def test_reset_live_service_failure_is_not_success(gcp_recording, monkeypatch):
    from app.adapters.fixture import ProbeResult

    c, adapter = gcp_recording
    _run(c, IDS[0])
    real = adapter.probe
    monkeypatch.setattr(adapter, "probe", lambda spec: ProbeResult("ACCESS_DENIED", "denied", source="test") if spec.get("service") == "document-service" else real(spec))
    p = c.post("/api/lab/reset/preview", json={}).json()
    r = c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["status"] == "INCOMPLETE" and r["actual_service_availability"] == "FAIL" and r["baseline_verified"] is False
    assert c.get("/api/scenarios/active").json()["active"] is not None


def test_reset_missing_results_does_not_claim_success_even_if_discovery_matches(gcp_recording, monkeypatch):
    c, adapter = gcp_recording
    _run(c, IDS[0])
    preview = c.post("/api/lab/reset/preview", json={}).json()
    original = adapter.apply_changes
    def apply_but_omit_results(ops, dry_run=False):
        original(ops, dry_run=dry_run)
        return []
    monkeypatch.setattr(adapter, "apply_changes", apply_but_omit_results)
    result = c.post("/api/lab/reset", json={"operation_token": preview["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert result["configuration_restored"] == "PASS"
    assert result["status"] == "INCOMPLETE" and result["baseline_verified"] is False
    assert result["active_scenario_cleared"] is False


# ------------------------------------------------------------------------------------------ recovery during operations
def test_post_restoration_discovery_failure_blocks_activation(gcp_recording, monkeypatch):
    from app.services import lab_reset

    c, _ = gcp_recording
    _run(c, IDS[0])
    p = c.post(f"/api/scenarios/{IDS[2]}/preview").json()
    monkeypatch.setattr(lab_reset, "actual_verification", lambda *a, **k: (_ for _ in ()).throw(ConnectionError("discovery timeout")))
    r, _ = _run(c, IDS[2], p)
    assert r.status_code == 409 and r.json()["error"]["code"] == "baseline_unverifiable"
    w = c.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["active"] and w["recovery"]["required"]


def test_reset_verification_exception_is_incomplete(client, monkeypatch):
    from app.services import lab_reset
    from test_scenario_workspace import flow

    flow(client, IDS[0], execute=False)
    monkeypatch.setattr(lab_reset, "actual_verification", lambda *a, **k: (_ for _ in ()).throw(TimeoutError("probe timeout")))
    p = client.post("/api/lab/reset/preview", json={}).json()
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["status"] == "INCOMPLETE" and r["archived_run"] is None
    assert client.get(f"/api/scenarios/{IDS[0]}/workspace").json()["recovery"]["required"]


def test_failed_rollback_marks_recovery(client, monkeypatch):
    from app.services.runtime import get_runtime
    from test_scenario_workspace import flow

    out = flow(client, IDS[0])
    pv = client.post(f"/api/scenarios/{IDS[0]}/rollback/preview", json={"run_id": out["run_id"]}).json()
    rt = get_runtime()
    monkeypatch.setattr(rt.adapter, "apply_changes", lambda ops, dry_run=False: [{"op": o.op, "target": o.target, "status": "failed"} for o in ops])
    r = client.post(f"/api/scenarios/{IDS[0]}/rollback", json={"run_id": out["run_id"], "operation_token": pv["operation_token"],
                                                                "approved_by": "t", "acknowledge": True}).json()
    assert r["status"] != "SUCCEEDED"
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["recovery"]["required"] and w["status"] != "ROLLED_BACK"


# ------------------------------------------------------------------------------------------ live-style attribution
def _runs():
    from app.database import session_scope
    from app.models import ScenarioRunRow

    with session_scope() as db:
        return {r.scenario_id: (r.run_id, r.created_at, json.loads(r.details_json).get("ended_at"))
                for r in db.query(ScenarioRunRow).order_by(ScenarioRunRow.id).all()}


def _event(eid, t, actor="reports", targets=None, name="storage.objects.get", **extra):
    """Synthetic normalized GCP audit event (untagged, live)."""
    from app.core.lab_model import as_utc
    from app.database import session_scope
    from app.models import EventRow
    from app.services.runtime import get_runtime

    t = as_utc(t)
    source = "firestore.googleapis.com" if name == "google.firestore.v1.Firestore.GetDocument" else "storage.googleapis.com"
    data = {"event_id": eid, "event_time": t.isoformat(), "event_name": name, "event_source": source, "service": source,
            "actor_identity": actor, "target_resources": targets or [], "outcome": "success", "data_source": "live", **extra}
    with session_scope() as db:
        db.add(EventRow(environment_id=get_runtime().settings.environment_id, event_id=eid, event_time=t, received_at=t, event_source=source, event_name=name, actor_identity=actor,
                        target_resource=", ".join(targets or []) or None, source_ip=None, outcome="success",
                        normalized_data_json=json.dumps(data), data_source="live"))


def _owner(eid):
    from app.database import session_scope
    from app.models import EventRow

    with session_scope() as db:
        return db.query(EventRow).filter(EventRow.event_id == eid).one().run_id


def _two_runs(c):
    """S1 then S2. S1's start is moved 10 minutes back so its run window has a realistic duration (mocked runs take ms)."""
    from app.database import session_scope
    from app.models import ScenarioRunRow

    assert _run(c, IDS[0])[0].status_code == 200
    with session_scope() as db:
        row = db.query(ScenarioRunRow).filter(ScenarioRunRow.scenario_id == IDS[0]).one()
        row.created_at = row.created_at - timedelta(minutes=10)
    assert _run(c, IDS[1])[0].status_code == 200
    return _runs()


def test_untagged_events_near_switch_boundary_go_to_the_supported_run(gcp_recording):
    from app.core.lab_model import as_utc
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = gcp_recording
    runs = _two_runs(c)
    s1_id, _, s1_end = runs[IDS[0]]
    s2_id, s2_start, _ = runs[IDS[1]]
    from app.core.threat_intelligence import parse_time
    boundary = parse_time(s1_end)
    # inside S1's window AND S2's 5-second start slack: same identity, so only the target scope can decide
    _event("near-s1", boundary - timedelta(seconds=1), targets=["sensitive-bucket"])
    _event("near-both", boundary - timedelta(seconds=1), name="GetIamPolicy", targets=[])  # no distinguishing target
    _event("mid-s2", as_utc(s2_start) + timedelta(seconds=30), name="google.firestore.v1.Firestore.GetDocument", targets=["customer-db"])
    on_ingest(get_runtime())
    assert _owner("near-s1") == s1_id
    assert _owner("near-both") is None  # ambiguous: kept unclassified, never the first match
    assert _owner("mid-s2") == s2_id
    late = c.get(f"/api/scenarios/{IDS[0]}/evidence?run_id={s1_id}").json()["late_evidence"]
    assert late and "near-s1" in late[-1]["event_ids"]


def test_unknown_session_and_post_reset_events_stay_unclassified(gcp_recording):
    from app.core.lab_model import utcnow
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = gcp_recording
    _two_runs(c)
    _event("unknown-role", utcnow(), actor="analytics", name="google.firestore.v1.Firestore.GetDocument", targets=["customer-db"])  # no known session
    p = c.post("/api/lab/reset/preview", json={}).json()
    c.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True})
    _event("after-reset", utcnow() + timedelta(seconds=10), targets=["sensitive-bucket"])
    on_ingest(get_runtime())
    assert _owner("unknown-role") is None and _owner("after-reset") is None
    ev = c.get(f"/api/scenarios/{IDS[0]}/evidence").json()
    assert {"unknown-role", "after-reset"} <= {e["event_id"] for e in ev["unclassified_events"]}


def test_late_authorized_setup_activity_attaches_to_its_archived_run(gcp_recording):
    from app.core.threat_intelligence import parse_time
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = gcp_recording
    runs = _two_runs(c)
    s1_id, s1_start, s1_end = runs[IDS[0]]
    _event("late-setup", parse_time(s1_end) - timedelta(seconds=20), actor="controller", name="SetIamPolicy",
           target_identity="reports", classification="setup")
    on_ingest(get_runtime())
    assert _owner("late-setup") == s1_id


def test_cross_run_detection_is_not_merged_into_either_run(gcp_recording):
    from app.core.lab_model import as_utc, utcnow
    from app.database import session_scope
    from app.models import IncidentRow
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest

    c, _ = gcp_recording
    runs = _two_runs(c)
    s1_id, _, s1_end = runs[IDS[0]]
    s2_id, s2_start, _ = runs[IDS[1]]
    from app.core.threat_intelligence import parse_time
    _event("x-s1", parse_time(s1_end) - timedelta(seconds=30), targets=["sensitive-bucket"])
    _event("x-s2", as_utc(s2_start) + timedelta(seconds=30), name="google.firestore.v1.Firestore.GetDocument", targets=["customer-db"])
    with session_scope() as db:
        db.add(IncidentRow(environment_id=get_runtime().settings.environment_id, title="mixed", scenario_id=None, affected_identity="reports", severity="High", severity_score=60,
                           status="DETECTED", mode="gcp", detected_at=utcnow(), mitre_json="[]", analysis_json="{}",
                           evidence_json=json.dumps({"supporting_event_ids": ["x-s1", "x-s2"]})))
    on_ingest(get_runtime())
    with session_scope() as db:
        mixed = db.query(IncidentRow).filter(IncidentRow.title == "mixed").one()
        assert mixed.run_id is None
    w = c.get(f"/api/scenarios/{IDS[1]}/workspace").json()
    assert w["run"]["run_id"] == s2_id


def test_duplicate_raw_audit_records_are_ignored(gcp_recording):
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime
    from app.services.scenario_service import render_dataset

    c, _ = gcp_recording
    _two_runs(c)
    rt = get_runtime()
    records, _ = render_dataset(rt, "scenario_1")
    for r in records:
        r.pop("_aegis_exercise", None)  # untagged live-style records
    first = inc.ingest_records(rt, records, "live")
    again = inc.ingest_records(rt, records, "live")
    assert first["stored"] > 0 and again["stored"] == 0 and again["duplicates"] == first["stored"]


def test_recorded_request_id_resolves_same_second_boundary_tie(gcp_recording):
    """An event inside BOTH runs' windows (archived S1 end and S2 start in the same CloudTrail second) with no
    distinguishing target is ambiguous by time alone, but its requestID was recorded by S2's own controlled activity:
    it must be attributed to S2 exactly (regression: back-to-back runs timed out waiting for evidence)."""
    from app.database import session_scope
    from app.models import ScenarioRunRow
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import on_ingest
    from app.core.threat_intelligence import parse_time

    c, _ = gcp_recording
    runs = _two_runs(c)
    s1_id, _, s1_end = runs[IDS[0]]
    s2_id, _, _ = runs[IDS[1]]
    with session_scope() as db:
        row = db.query(ScenarioRunRow).filter(ScenarioRunRow.run_id == s2_id).one()
        d = json.loads(row.details_json or "{}")
        d["activity_requests"] = [{"request_id": "req-tie-0001", "event_name": "GetIamPolicy", "event_source": "storage.googleapis.com",
                                   "actor_identity": "reports", "outcome": "ALLOWED"}]
        row.details_json = json.dumps(d)
    t = parse_time(s1_end) - timedelta(seconds=1)
    _event("tie-without-request", t, name="GetIamPolicy", targets=[])
    _event("tie-with-request", t, name="GetIamPolicy", targets=[], request_id="req-tie-0001")
    on_ingest(get_runtime())
    assert _owner("tie-without-request") is None  # still ambiguous: never guessed
    assert _owner("tie-with-request") == s2_id
