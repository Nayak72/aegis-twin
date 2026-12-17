"""Universal workflow orchestration in Fixture mode; these tests never execute live GCP operations.

The contract follows the canonical 18-stage workflow (`services/workflow_models.py`): uppercase stage IDs, terminal
statuses preserved through GENERATING_REPORT -> REPORT_READY, and Live GCP requests refused without an operator session.
"""
import json
import threading
import time

from test_v3_safety import gcp_recording  # noqa: F401


IDS = ["excessive_storage_access", "risky_service_account_impersonation", "unauthorized_cloud_run_invocation", "abnormal_data_collection"]


def _wait(client, wf_id, timeout=30.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        wf = client.get(f"/api/workflows/{wf_id}").json()
        if wf["stage"] == "REPORT_READY" or wf["status"] == "WAITING_FOR_AUTHORIZATION":
            return wf
        time.sleep(0.05)
    raise AssertionError(f"workflow {wf_id} did not settle")


def test_fixture_workflows_complete_and_preserve_history(client):
    runs = []
    for index, sid in enumerate(IDS):
        key = f"test-workflow-{index}"
        response = client.post(f"/api/scenarios/{sid}/execute", json={"idempotency_key": key})
        assert response.status_code == 200, response.text
        workflow = response.json()
        assert workflow["status"] == "COMPLETED", workflow
        assert workflow["stage"] == "REPORT_READY" and workflow["run_id"]
        assert workflow["report_status"] == "READY" and workflow["progress_pct"] == 100
        assert client.get(f"/api/scenarios/workflows/{workflow['workflow_id']}").json() == workflow
        assert client.get("/api/scenarios/workflows/latest").json()["workflow"] == workflow
        # Same key + same payload replays the stored workflow instead of starting another one
        assert client.post(f"/api/scenarios/{sid}/execute", json={"idempotency_key": key}).json() == workflow
        report = client.get(f"/api/scenarios/{sid}/report", params={"run_id": workflow["run_id"]})
        assert report.status_code == 200
        by_workflow = client.get(f"/api/workflows/{workflow['workflow_id']}/report")
        assert by_workflow.status_code == 200 and by_workflow.json()["workflow_id"] == workflow["workflow_id"]
        runs.append((sid, workflow["run_id"]))
    for sid, run_id in runs:
        assert client.get(f"/api/scenarios/{sid}/report", params={"run_id": run_id}).status_code == 200
    mismatch = client.post(f"/api/scenarios/{IDS[0]}/execute", json={"idempotency_key": "test-workflow-1"})
    assert mismatch.status_code == 409
    assert mismatch.json()["error"]["code"] == "idempotency_conflict"


def test_gcp_mode_requires_operator_session_before_any_workflow(gcp_recording):
    client, adapter = gcp_recording
    assert client.post("/api/auth/logout").status_code == 200
    response = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json={"idempotency_key": "test-gcp-blocked"})
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "operator_session_required"
    sync = client.post(f"/api/scenarios/{IDS[0]}/execute", json={"idempotency_key": "test-gcp-blocked-sync"})
    assert sync.status_code in (401, 409)
    assert not adapter.mutations


def test_workflow_failure_is_persisted_and_same_key_does_not_retry(client, monkeypatch):
    from app.services import scenario_workspace

    def fail_simulation(*args, **kwargs):
        raise RuntimeError("injected simulation failure")
    monkeypatch.setattr(scenario_workspace, "simulate", fail_simulation)
    body = {"idempotency_key": "test-workflow-failure"}
    first = client.post(f"/api/scenarios/{IDS[0]}/execute", json=body).json()
    first = _wait(client, first["workflow_id"])
    # The terminal FAILED status survives report generation; the failing stage is recorded in stage_states
    assert first["status"] == "FAILED" and first["outcome"] == "FAILED" and first["run_id"]
    assert first["stage"] == "REPORT_READY" and first["report_status"] == "READY"
    assert first["stage_states"]["SIMULATING_STRATEGIES"]["status"] == "FAILED"
    assert "injected simulation failure" in first["error_message"]
    second = client.post(f"/api/scenarios/{IDS[0]}/execute", json=body).json()
    assert second["workflow_id"] == first["workflow_id"] and second["status"] == "FAILED"
    history = client.get(f"/api/scenarios/{IDS[0]}/history").json()
    assert len(history) == 1
    report = client.get(f"/api/workflows/{first['workflow_id']}/report").json()
    assert report["workflow"]["status"] == "FAILED"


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
        assert started["status"] in ("PENDING", "RUNNING") and started["workflow_id"]
        assert entered.wait(10)
        current = client.get("/api/scenarios/workflows/latest").json()["workflow"]
        assert current["workflow_id"] == started["workflow_id"] and current["stage"] == "SIMULATING_STRATEGIES"
        ctx = client.get("/api/lab/context").json()
        assert ctx["active_workflow_id"] == started["workflow_id"]
        assert ctx["mutation_eligibility"]["can_start_workflow"] is False
        retry = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json=body)
        assert retry.status_code == 202 and retry.json()["workflow_id"] == started["workflow_id"]
        concurrent = client.post(f"/api/scenarios/{IDS[1]}/execute-async", json={"idempotency_key": "different-async-key"})
        assert concurrent.status_code == 409
        assert concurrent.json()["error"]["code"] == "workflow_in_progress"
        assert concurrent.json()["error"]["details"]["workflow_id"] == started["workflow_id"]
    finally:
        release.set()
    finished = _wait(client, started["workflow_id"])
    assert finished["status"] == "COMPLETED", finished


def test_interrupted_workflow_does_not_restart_with_same_key(client, monkeypatch):
    from app.database import session_scope
    from app.models import ScenarioWorkflowRow
    from app.services import lab_controller, scenario_executor, scenario_workspace
    from app.services.runtime import get_runtime
    from app.services.workflow_models import initial_stage_states

    env_id = get_runtime().settings.environment_id
    stages = initial_stage_states()
    stages["EXECUTING_CONTAINMENT"]["status"] = "RUNNING"
    with session_scope() as db:
        db.add(ScenarioWorkflowRow(id="interrupted-workflow", environment_id=env_id, idempotency_key="interrupted-key",
                                   scenario_id=IDS[0], mode="fixture", status="RUNNING", stage="EXECUTING_CONTAINMENT",
                                   stage_states_json=json.dumps(stages), details_json="{}"))
    out = lab_controller.reconcile_on_startup(get_runtime())
    assert "interrupted-workflow" in out["interrupted"]

    def forbid_retry(*args, **kwargs):
        raise AssertionError("interrupted workflow must not rerun")
    monkeypatch.setattr(scenario_workspace, "stage_activate_scenario", forbid_retry)
    monkeypatch.setattr(scenario_executor, "_execute_containment_ops", forbid_retry)
    response = client.post(f"/api/scenarios/{IDS[0]}/execute-async", json={"idempotency_key": "interrupted-key"})
    assert response.status_code == 202
    assert response.json()["workflow_id"] == "interrupted-workflow"
    assert response.json()["status"] == "INTERRUPTED"
    assert response.json()["stage_states"]["EXECUTING_CONTAINMENT"]["status"] == "FAILED"
    ctx = client.get("/api/lab/context").json()
    assert ctx["lab_health"] == "RECOVERY_REQUIRED"
