"""Regression tests for bugs found in the code review."""
import json
from datetime import timedelta

from app.core.lab_model import utcnow
from app.schemas import ChangeOp
from conftest import run_full_workflow


def _reports_user_event(rt, event_id: str, run_id: str) -> dict:
    from app.services.scenario_service import render_dataset
    records, _ = render_dataset(rt, "scenario_1", run_id)
    event = next(r for r in records if (r.get("protoPayload") or {}).get("methodName") == "storage.objects.get"
                 and rt.lab.names["sensitive-bucket"] in (r.get("protoPayload") or {}).get("resourceName", ""))
    event["insertId"] = event_id
    return event


def test_post_execution_activity_creates_one_follow_up_not_one_per_ingest(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    result = run_full_workflow(client, "excessive_storage_access")
    run_id = result["run"]["run_id"]
    rt = get_runtime()
    ingest_records(rt, [_reports_user_event(rt, "late-1", run_id)], "fixture")
    ingest_records(rt, [_reports_user_event(rt, "late-2", run_id)], "fixture")
    # unrelated ingest re-runs detection over the same window
    client.post("/api/events/replay", json={"dataset": "normal"})
    titles = [i["title"] for i in client.get("/api/incidents").json()]
    assert sum(t.startswith("Follow-up") for t in titles) == 1, titles


def test_reset_cannot_widen_scope_beyond_preview(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    rt.adapter.apply_changes([ChangeOp(op="set_service_account_enabled", target="analytics", target_type="service_account", enabled=False)])
    p = client.post("/api/lab/reset/preview", json={"reenable_service_accounts": False}).json()
    assert p["already_baseline"] is True
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True,
                                            "reenable_service_accounts": True})
    env = rt.environment(fresh=True)
    # either rejected, or executed exactly what was previewed (key stays inactive)
    assert r.status_code != 200 or env.identity("analytics").disabled


def test_unexpected_adapter_error_does_not_leave_action_running(client, monkeypatch):
    from app.services.runtime import get_runtime

    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()

    def boom(*a, **k):
        raise RuntimeError("adapter crashed")
    monkeypatch.setattr(get_runtime().adapter, "apply_changes", boom)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 200 and r.json()["status"] == "FAILED" and "may have started" in r.json()["error"]
    inc = client.get(f"/api/incidents/{iid}").json()
    assert inc["actions"][-1]["execution_status"] == "FAILED"
    assert inc["status"] == "FAILED"


def test_expired_approval_status_is_persisted(client):
    from app.core.lab_model import utcnow
    from app.database import session_scope
    from app.models import ActionRow

    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
    with session_scope() as db:
        db.get(ActionRow, ap["id"]).approval_expires_at = utcnow() - timedelta(seconds=1)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 403
    action = client.get(f"/api/incidents/{iid}").json()["actions"][-1]
    assert action["approval_status"] == "EXPIRED" and action["execution_status"] == "PENDING"


def test_stopping_an_unstarted_consumer_does_not_stop_another():
    from app.adapters.gcp_events import PubSubEventConsumer

    def consumer():
        return PubSubEventConsumer(subscriber_client=object(), subscription_path="projects/p/subscriptions/s", project_id="p",
                                   on_records=lambda r: None, on_failure=lambda m, r: None, monitor_state={}, pull_interval_seconds=0.01)
    a, b = consumer(), consumer()
    a.poll_once = lambda: 0
    assert a.start() is True
    try:
        b.stop()
        assert a._thread is not None and a._thread.is_alive()
    finally:
        a.stop()


def test_report_uses_executed_action_and_inapplicable_disruption_is_na(client):
    out = run_full_workflow(client, "abnormal_data_collection")
    iid = out["incident_id"]
    rep = client.get(f"/api/incidents/{iid}/report").json()
    assert rep["remediation_result"]["status"] == "SUCCEEDED"
    restore = next(s for s in rep["strategies_compared"] if not s["applicable"])
    assert restore["disruption"] is None
    html = client.get(f"/api/incidents/{iid}/report?format=html").text
    assert "Restore approved IAM bindings" in html


def test_twin_actual_view_available_before_verification(client):
    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    r = client.get(f"/api/twin?incident_id={iid}&view=actual").json()
    assert r["view"] == "actual_current"


def test_reset_restores_drifted_service_account_binding(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    env = rt.adapter._load()
    from app.schemas import IamBinding
    env.identity("analytics").iam_policy.bindings.append(IamBinding(role="roles/iam.serviceAccountTokenCreator", members=[rt.lab.member("reports")]))
    rt.adapter._save(env)
    p = client.post("/api/lab/reset/preview", json={}).json()
    assert not p["already_baseline"]
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["baseline_verified"] is True
    assert all(rt.lab.member("reports") not in b.members for b in rt.environment(fresh=True).identity("analytics").iam_policy.bindings)


def test_storage_binding_removal_covers_whole_bucket(fixture_env):
    from datetime import datetime, timezone

    from app.core.simulator import IncidentContext, run_simulation
    from helpers import scenario_env

    env, lab = fixture_env
    r = run_simulation(scenario_env(env, lab, 1), IncidentContext(1, "reports", [], set(), datetime.now(timezone.utc)), lab)
    restore = next(s for s in r["strategies"] if s["strategy_id"] == "RESTORE_IAM_BINDINGS:sensitive-bucket")
    assert any(o["op"] == "remove_iam_binding_member" and o["target"] == "sensitive-bucket" and o["member"] == lab.member("reports") for o in restore["ops"])


def test_metrics_event_activity_is_chronological(client):
    client.post("/api/events/replay", json={"dataset": "normal"})
    acts = client.get("/api/metrics").json()["event_activity"]
    assert acts and all("bucket" in a for a in acts)
    assert [a["bucket"] for a in acts] == sorted(a["bucket"] for a in acts)


def test_impersonation_binding_safety_limits(fixture_env):
    import pytest

    from app.core.safety import SafetyError, validate_ops

    env, lab = fixture_env
    grant = ChangeOp(op="add_iam_binding_member", target="analytics", target_type="service_account",
                     role="roles/iam.serviceAccountTokenCreator", member=lab.member("reports"))
    assert validate_ops([grant], env, lab, "scenario")
    with pytest.raises(SafetyError):
        validate_ops([grant], env, lab, "remediation")
    external = grant.model_copy(update={"member": "user:outside@example.com"})
    with pytest.raises(SafetyError):
        validate_ops([external], env, lab, "scenario")


def test_impersonation_binding_update_preserves_other_members():
    from google.iam.v1 import policy_pb2
    from app.adapters.gcp_remediation import _mutate_proto_bindings

    role = "roles/iam.serviceAccountTokenCreator"
    original = "serviceAccount:other@example.iam.gserviceaccount.com"
    added = "serviceAccount:reports@example.iam.gserviceaccount.com"
    policy = policy_pb2.Policy(etag=b"revision", bindings=[policy_pb2.Binding(role=role, members=[original])])
    op = ChangeOp(op="add_iam_binding_member", target="analytics", target_type="service_account", role=role, member=added)
    assert _mutate_proto_bindings(policy, op, {added})[0]
    assert set(policy.bindings[0].members) == {original, added}
    assert policy.etag == b"revision"


def test_reset_preview_scope_mismatch_rejected(client):
    p = client.post("/api/lab/reset/preview", json={"reenable_service_accounts": False}).json()
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True,
                                            "reenable_service_accounts": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "preview_mismatch"
