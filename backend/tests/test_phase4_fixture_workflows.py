"""Phase 4 regression tests: universal Fixture workflow across all 4 scenarios, reports, idempotency, and transitions."""
from __future__ import annotations

import time

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.services import report_service, scenario_executor
from app.services.workflow_models import TERMINAL_WORKFLOW_STATUSES

CANONICAL_SCENARIOS = [
    "excessive_s3_access",
    "risky_role_assumption",
    "unauthorized_lambda_permission",
    "abnormal_data_collection",
]


def _wait_workflow(c: TestClient, workflow_id: str, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        res = c.get(f"/api/workflows/{workflow_id}")
        assert res.status_code == 200
        wf = res.json()
        if wf["status"] in TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}:
            return wf
        time.sleep(0.05)
    raise AssertionError(f"workflow {workflow_id} did not finish within {timeout}s")


@pytest.mark.parametrize("scenario_id", CANONICAL_SCENARIOS)
def test_universal_fixture_workflow_end_to_end_all_four_scenarios(client: TestClient, scenario_id: str):
    # 1. Unified preview
    prv = client.post(f"/api/scenarios/{scenario_id}/workflow/preview", json={"reactivate_keys": True})
    assert prv.status_code == 200
    prv_data = prv.json()
    assert prv_data["mode"] == "fixture"
    assert prv_data["mode_label"] == "Fixture"
    assert prv_data["eligible"] is True
    assert prv_data["requires_authorization"] is False
    if scenario_id == "abnormal_data_collection":
        assert prv_data["disruption_disclosure"]["expected_weight"] == 0.80

    # 2. Start unified workflow (HTTP 202)
    idem = f"fix-{scenario_id}-001"
    st = client.post(
        f"/api/scenarios/{scenario_id}/workflow/start",
        json={"idempotency_key": idem, "preview_id": prv_data["preview_id"]},
    )
    assert st.status_code == 202
    wf_start = st.json()
    wf_id = wf_start["workflow_id"]

    # Immediately verify idempotent replay & conflicting payload rejection
    replay = client.post(
        f"/api/scenarios/{scenario_id}/workflow/start",
        json={"idempotency_key": idem, "preview_id": prv_data["preview_id"]},
    )
    assert replay.status_code == 202
    assert replay.json()["workflow_id"] == wf_id

    mismatch = client.post(
        f"/api/scenarios/{scenario_id}/workflow/start",
        json={"idempotency_key": idem, "preview_id": "different-preview"},
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["error"]["code"] == "idempotency_conflict"

    # Wait for automated completion without any second trigger button!
    wf = _wait_workflow(client, wf_id)
    assert wf["status"] == "COMPLETED"
    assert wf["stage"] == "REPORT_READY"
    assert wf["progress_pct"] == 100
    assert wf["run_id"]
    assert wf["security_status"] == "PASS"
    assert wf["report_status"] == "READY"
    assert wf["report_revision_id"]

    # Check Stage transitions & skipped auth stages in fixture mode
    assert wf["stage_states"]["WAITING_FOR_ACTIVATION_AUTHORIZATION"]["status"] == "SKIPPED"
    assert wf["stage_states"]["WAITING_FOR_CONTAINMENT_AUTHORIZATION"]["status"] == "SKIPPED"
    assert wf["stage_states"]["EXECUTING_CONTAINMENT"]["status"] == "COMPLETED"

    if scenario_id == "abnormal_data_collection":
        assert wf["availability_status"] == "FAIL"
        assert wf["outcome"] == "CONTAINED_WITH_DISRUPTION"
    else:
        assert wf["availability_status"] == "PASS"
        assert wf["outcome"] == "CONTAINED"

    # Verify /api/lab/context & /api/scenarios/{id}/workspace?run_id=... agree 100%
    ctx = client.get("/api/lab/context").json()
    assert ctx["active_run_id"] == wf["run_id"]
    assert ctx["active_scenario_id"] == scenario_id
    assert ctx["lab_health"] == "SCENARIO_ACTIVE"

    ws_data = client.get(f"/api/scenarios/{scenario_id}/workspace", params={"run_id": wf["run_id"]}).json()
    assert ws_data["run_id"] == wf["run_id"]
    assert ws_data["workflow_id"] == wf_id
    assert ws_data["revisions"]["environment_revision"]
    assert ws_data["revisions"]["evidence_revision"]
    assert ws_data["revisions"]["dependency_revision"]

    # Verify workflow JSON & HTML reports share exact revision_id and content_digest
    rep_json = client.get(f"/api/workflows/{wf_id}/report").json()
    rep_html = client.get(f"/api/workflows/{wf_id}/report", params={"format": "html"}).text
    assert rep_json["workflow_id"] == wf_id
    assert rep_json["run_id"] == wf["run_id"]
    assert rep_json["revision_id"] == wf["report_revision_id"]
    assert rep_json["content_digest"] in rep_html


def test_sequential_cross_scenario_execution_without_contamination(client: TestClient):
    runs = {}
    for idx, sc_id in enumerate(CANONICAL_SCENARIOS):
        res = client.post(
            f"/api/scenarios/{sc_id}/workflow/start",
            json={"idempotency_key": f"seq-run-{idx}-{sc_id}"},
        )
        assert res.status_code == 202
        wf = _wait_workflow(client, res.json()["workflow_id"])
        assert wf["status"] == "COMPLETED"
        assert wf["stage"] == "REPORT_READY"
        runs[sc_id] = wf["run_id"]

    # Earlier runs should now be cleanly archived while latest run remains active
    assert len(set(runs.values())) == 4
    ctx = client.get("/api/lab/context").json()
    assert ctx["active_scenario_id"] == CANONICAL_SCENARIOS[-1]
    assert ctx["active_run_id"] == runs[CANONICAL_SCENARIOS[-1]]

    for sc_id in CANONICAL_SCENARIOS[:-1]:
        hist = client.get(f"/api/scenarios/{sc_id}/history").json()
        assert len(hist) == 1
        assert hist[0]["run_id"] == runs[sc_id]
        assert hist[0]["archived"] is True
        assert hist[0]["active"] is False


def test_workflow_report_with_null_run_id_preserves_failure_status_and_retry(tmp_path):
    from app.adapters.fixture import FixtureLab

    class _BlockedOperatorAwsAdapter(FixtureLab):
        def validate_operator(self):
            return {"status": "FAIL", "detail": "operator denied for test"}

        def monitoring_health(self):
            return {"mode": "aws", "status": "PASS", "checks": [], "identity_status": "PASS", "identity_checks": []}

        def discover(self):
            env = super().discover()
            env.mode = "aws"
            env.account_id = "111122223333"
            env.region = "ap-southeast-2"
            return env

    cfg = Settings(
        mode="aws", aws_region="ap-southeast-2", allowed_account_id="111122223333",
        operator_user_name="op", operator_secret="s3cr3t", dry_run=False,
        sqs_queue_url="https://sqs.ap-southeast-2.amazonaws.com/111122223333/q",
        database_url=f"sqlite:///{(tmp_path / 'nullrun.db').as_posix()}",
        runtime_dir=tmp_path / "runtime", snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports", fixture_dir=Settings().fixture_dir, event_poll_enabled=False,
    )
    with TestClient(create_app(cfg, adapter=_BlockedOperatorAwsAdapter(cfg)), headers={"X-AegisTwin-Client": "tests"}) as c:
        login = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "s3cr3t"}).json()
        csrf = login["csrf_token"]
        st = c.post(
            "/api/scenarios/excessive_s3_access/workflow/start",
            json={"idempotency_key": "blocked-pre-run-001"},
            headers={"X-AegisTwin-CSRF": csrf},
        )
        assert st.status_code == 202
        wf_id = st.json()["workflow_id"]
        wf = _wait_workflow(c, wf_id)
        assert wf["run_id"] is None
        assert wf["status"] == "BLOCKED"
        assert wf["outcome"] == "BLOCKED"
        assert wf["stage"] == "REPORT_READY"
        assert wf["report_status"] == "READY"

        rep = c.get(f"/api/workflows/{wf_id}/report").json()
        assert rep["run_id"] is None
        assert rep["workflow"]["status"] == "BLOCKED"
        assert rep["report_status"] == "READY"

        # Independent report failure retry preserves BLOCKED terminal workflow status
        report_service.record_report_failure(wf_id, "transient render error")
        assert c.get(f"/api/workflows/{wf_id}").json()["report_status"] == "FAILED"
        retried = c.post(f"/api/workflows/{wf_id}/report/retry", headers={"X-AegisTwin-CSRF": csrf})
        assert retried.status_code == 200
        assert retried.json()["report_status"] == "READY"
        assert c.get(f"/api/workflows/{wf_id}").json()["status"] == "BLOCKED"
