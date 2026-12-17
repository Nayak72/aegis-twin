"""Mutation stages must not accept incomplete or unrelated adapter results."""
import pytest

from app.core.changes import results_match_operations
from app.schemas import ChangeOp


@pytest.mark.parametrize("results", [
    [],
    [{"op": "remove_iam_binding_member", "target": "sensitive-bucket", "role": "wrong", "member": "serviceAccount:reports@example.com", "status": "applied"}],
    [{"op": "remove_iam_binding_member", "target": "other", "role": "roles/storage.objectViewer", "member": "serviceAccount:reports@example.com", "status": "applied"}],
    [{"op": "add_iam_binding_member", "target": "sensitive-bucket", "role": "roles/storage.objectViewer", "member": "serviceAccount:reports@example.com", "status": "applied"}],
    [{"op": "remove_iam_binding_member", "target": "sensitive-bucket", "role": "roles/storage.objectViewer", "member": "serviceAccount:reports@example.com", "status": "failed"}],
    None,
])
def test_incomplete_or_mismatched_results_rejected(results):
    ops = [ChangeOp(op="remove_iam_binding_member", target="sensitive-bucket", target_type="bucket", role="roles/storage.objectViewer", member="serviceAccount:reports@example.com")]
    assert not results_match_operations(ops, results)


def test_exact_results_and_empty_plan():
    ops = [ChangeOp(op="remove_iam_binding_member", target="sensitive-bucket", target_type="bucket", role="roles/storage.objectViewer", member="serviceAccount:reports@example.com")]
    assert results_match_operations(ops, [{"op": "remove_iam_binding_member", "target": "sensitive-bucket", "role": "roles/storage.objectViewer", "member": "serviceAccount:reports@example.com", "status": "applied"}])
    assert results_match_operations([], [])


def test_fixture_does_not_replay_events_after_incomplete_setup(client, monkeypatch):
    from app.services.runtime import get_runtime

    monkeypatch.setattr(get_runtime().adapter, "apply_changes", lambda *_args, **_kwargs: [])
    response = client.post("/api/scenarios/excessive_storage_access/run", json={})
    assert response.status_code == 200
    result = response.json()
    assert result["status"] == "SETUP_FAILED" and result["run"]["status"] == "FAILED"
    evidence = client.get("/api/scenarios/excessive_storage_access/evidence", params={"run_id": result["run_id"]}).json()
    assert not evidence["events"] and evidence["incident"] is None
