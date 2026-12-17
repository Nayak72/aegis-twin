from datetime import timedelta

import pytest

from app.core.safety import SafetyError, validate_project, validate_ops
from app.schemas import ChangeOp
from fakes import RecordingGcpLikeAdapter


def _to_approval(client, scenario="unauthorized_cloud_run_invocation"):
    iid = client.post(f"/api/scenarios/{scenario}/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
    return iid, ap


def test_wrong_project_rejected():
    class WrongProject:
        def allowed_project(self): return "lab-project"
        def caller_project(self): return "other-project"
    with pytest.raises(SafetyError):
        validate_project(WrongProject())


def test_wrong_resource_rejected(fixture_env):
    env, lab = fixture_env
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="remove_iam_binding_member", target="outside", target_type="bucket", role="roles/storage.objectViewer", member=lab.member("reports"))], env, lab, "remediation")


def test_protected_identity_rejected(fixture_env):
    env, lab = fixture_env
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="set_service_account_enabled", target="document", target_type="service_account", enabled=False)], env, lab, "remediation")


def test_arbitrary_allow_policy_rejected(fixture_env):
    env, lab = fixture_env
    op = ChangeOp(op="add_iam_binding_member", target="sensitive-bucket", target_type="bucket",
                  role="roles/storage.admin", member=lab.member("reports"))
    with pytest.raises(SafetyError):
        validate_ops([op], env, lab, "remediation")


def test_mismatched_resource_name_rejected(fixture_env):
    env, lab = fixture_env
    env.identity("reports").resource_name = "projects/other/serviceAccounts/not-the-lab"
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="remove_iam_binding_member", target="reports", target_type="service_account", role="roles/iam.serviceAccountTokenCreator", member=lab.member("analytics"))], env, lab, "remediation")


def test_missing_approval_rejected(client):
    iid, ap = _to_approval(client)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": "wrong"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "invalid_approval"


def test_unacknowledged_approval_rejected(client):
    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    r = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t"})
    assert r.status_code == 400


def test_execution_before_approval_impossible(client):
    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": 1, "approval_token": "x"})
    assert r.status_code in (404, 409)  # scenario-owned: rejected by the workspace (no approval) before any lookup


def test_expired_approval_rejected(client):
    from app.database import session_scope
    from app.models import ActionRow
    from app.core.lab_model import utcnow

    iid, ap = _to_approval(client)
    with session_scope() as db:
        db.get(ActionRow, ap["id"]).approval_expires_at = utcnow() - timedelta(seconds=1)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 403 and r.json()["error"]["code"] == "approval_expired"


def test_stale_simulation_rejected(client):
    from app.services.runtime import get_runtime

    iid = client.post("/api/scenarios/unauthorized_cloud_run_invocation/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    rt = get_runtime()
    rt.adapter.apply_changes([ChangeOp(op="remove_iam_binding_member", target="document-service", target_type="cloud_run", role="roles/run.invoker", member=rt.lab.member("reports"))])
    r = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_simulation"


def test_environment_change_after_approval_blocks_execution(client):
    from app.services.runtime import get_runtime

    iid, ap = _to_approval(client)
    rt = get_runtime()
    rt.adapter.apply_changes([ChangeOp(op="remove_iam_binding_member", target="document-service", target_type="cloud_run", role="roles/run.invoker", member=rt.lab.member("reports"))])
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 409


def test_duplicate_execution_prevented(client):
    iid, ap = _to_approval(client)
    body = {"action_id": ap["id"], "approval_token": ap["approval_token"]}
    assert client.post(f"/api/incidents/{iid}/remediate", json=body).status_code == 200
    r = client.post(f"/api/incidents/{iid}/remediate", json=body)
    assert r.status_code == 409 and r.json()["error"]["code"] == "duplicate_execution"


def test_snapshot_failure_prevents_execution(client, monkeypatch):
    from app.services import incident_service
    from app.services.runtime import get_runtime

    iid, ap = _to_approval(client)
    rev_before = get_runtime().revision()

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(incident_service, "write_snapshot", boom)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "remediation_aborted"
    assert get_runtime().revision() == rev_before  # no change applied


def test_dry_run_makes_no_mutating_calls(settings):
    adapter = RecordingGcpLikeAdapter(settings)
    op = ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False)
    result = adapter.apply_changes([op], dry_run=True)
    assert result[0]["status"] == "dry_run"
    assert not adapter.mutations
    assert not adapter.discover().identity("reports").disabled


def test_partial_completion_reports_failure(settings):
    adapter = RecordingGcpLikeAdapter(settings, fail_after=1)
    ops = [
        ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False),
        ChangeOp(op="set_service_account_enabled", target="analytics", target_type="service_account", enabled=False),
    ]
    result = adapter.apply_changes(ops, dry_run=False)
    assert [item["status"] for item in result] == ["applied", "failed"]
    assert len(adapter.mutations) == 1
    assert adapter.discover().identity("reports").disabled
    assert not adapter.discover().identity("analytics").disabled


def test_unvalidated_operator_blocks_mutation(settings):
    adapter = RecordingGcpLikeAdapter(settings)
    adapter.validate_operator = lambda: {"status": "FAIL", "detail": "project mismatch"}
    with pytest.raises(SafetyError):
        validate_project(adapter)
    assert not adapter.mutations
