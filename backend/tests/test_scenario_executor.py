"""Fixture workflow orchestration; these tests never execute live AWS operations."""
import pytest
import threading
import time

from test_v3_safety import aws  # noqa: F401


IDS = ["excessive_s3_access", "risky_role_assumption", "unauthorized_lambda_permission", "abnormal_data_collection"]


def test_fixture_workflows_complete_and_preserve_history(client):
    runs = []
    for index, sid in enumerate(IDS):
        key = f"test-workflow-{index}"
        response = client.post(f"/api/scenarios/{sid}/execute", json={"idempotency_key": key})
        assert response.status_code == 200, response.text
        workflow = response.json()
        assert workflow["status"] == "COMPLETED", workflow
        assert workflow["stage"] == "report_ready" and workflow["run_id"]
        assert client.get(f"/api/scenarios/workflows/{workflow['workflow_id']}").json() == workflow
        assert client.get("/api/scenarios/workflows/latest").json()["workflow"] == workflow
        assert client.post(f"/api/scenarios/{sid}/execute", json={"idempotency_key": key}).json() == workflow
        report = client.get(f"/api/scenarios/{sid}/report", params={"run_id": workflow["run_id"]})
        assert report.status_code == 200
        runs.append((sid, workflow["run_id"]))
    for sid, run_id in runs:
        assert client.get(f"/api/scenarios/{sid}/report", params={"run_id": run_id}).status_code == 200
    mismatch = client.post(f"/api/scenarios/{IDS[0]}/execute", json={"idempotency_key": "test-workflow-1"})
    assert mismatch.status_code == 409


def test_aws_mode_cannot_use_fixture_workflow(aws):
    client, adapter = aws
    response = client.post(f"/api/scenarios/{IDS[0]}/execute", json={"idempotency_key": "test-aws-blocked"})
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "workflow_mode_unsupported"
    assert not adapter.mutations


def test_workflow_failure_is_persisted_and_same_key_does_not_retry(client, monkeypatch):
    from app.services import scenario_workspace

    def fail_simulation(*args, **kwargs):
        raise RuntimeError("injected simulation failure")
    monkeypatch.setattr(scenario_workspace, "simulate", fail_simulation)
    body = {"idempotency_key": "test-workflow-failure"}
    first = client.post(f"/api/scenarios/{IDS[0]}/execute", json=body).json()
    assert first["status"] == "FAILED" and first["stage"] == "simulating" and first["run_id"]
    assert "injected simulation failure" in first["error"]
    second = client.post(f"/api/scenarios/{IDS[0]}/execute", json=body).json()
    assert second == first
    history = client.get(f"/api/scenarios/{IDS[0]}/history").json()
    assert len(history) == 1


def test_async_workflow_returns_id_and_recovers_while_running(client, monkeypatch):
    from app.services import scenario_workspace

    entered, release = threading.Event(), threading.Event()
    original = scenario_workspace.simulate
    def paused_simulation(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return original(*args, **kwargs)
    monkeypatch.setattr(scenario_workspace, "simulate", paused_simulation)
    body = {"idempotency_key": "test-async-workflow"}
    try:
        response = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json=body)
        assert response.status_code == 202
        started = response.json()
        assert started["status"] == "RUNNING" and started["workflow_id"]
        assert entered.wait(10)
        current = client.get("/api/scenarios/workflows/latest").json()["workflow"]
        assert current["workflow_id"] == started["workflow_id"] and current["stage"] == "simulating"
        retry = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json=body)
        assert retry.status_code == 202 and retry.json()["workflow_id"] == started["workflow_id"]
        concurrent = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json={"idempotency_key": "different-async-key"})
        assert concurrent.status_code == 409
        assert concurrent.json()["error"]["code"] == "workflow_in_progress"
        assert concurrent.json()["error"]["details"]["workflow_id"] == started["workflow_id"]
    finally:
        release.set()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        finished = client.get(f"/api/scenarios/workflows/{started['workflow_id']}").json()
        if finished["status"] != "RUNNING":
            break
        time.sleep(0.05)
    assert finished["status"] == "COMPLETED", finished


def test_interrupted_workflow_does_not_restart_with_same_key(client, monkeypatch):
    from app.database import session_scope
    from app.models import ScenarioWorkflowRow
    from app.services import scenario_executor, scenario_workspace

    with session_scope() as db:
        db.add(ScenarioWorkflowRow(id="interrupted-workflow", idempotency_key="interrupted-key", scenario_id=IDS[0],
                                   mode="fixture", status="RUNNING", stage="containing", details_json="{}"))
    scenario_executor.reconcile_interrupted()
    def forbid_retry(*args, **kwargs):
        raise AssertionError("interrupted workflow must not rerun")
    monkeypatch.setattr(scenario_workspace, "run", forbid_retry)
    response = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json={"idempotency_key": "interrupted-key"})
    assert response.status_code == 202
    assert response.json()["status"] == "INTERRUPTED"
    assert response.json()["stage"] == "containing"
