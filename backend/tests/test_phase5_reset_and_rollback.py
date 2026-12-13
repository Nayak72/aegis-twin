"""Phase 5 regression tests: 11-stage durable Lab Reset, RESTORED_UNVERIFIED archival fix, coordinated reset, CLI zero-op reset, and Rollback."""
from __future__ import annotations

import json
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.lab_model import utcnow
from app.database import session_scope
from app.main import create_app
from app.models import IncidentRow, LabRecoveryRow, LabResetRow, LabWorkflowReservationRow, ScenarioRunRow
from app.services import lab_controller, scenario_workspace
from app.services.workflow_models import RESET_STAGES, TERMINAL_WORKFLOW_STATUSES
from test_v3_safety import IDS, aws  # noqa: F401


def _wait_wf(c: TestClient, wf_id: str, target=TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = c.get(f"/api/workflows/{wf_id}").json()
        if r["status"] in target:
            return r
        time.sleep(0.05)
    raise AssertionError(f"workflow {wf_id} timed out")


def test_fixture_11_stage_durable_reset_idempotency_and_consecutive_resets(client: TestClient):
    # Complete Scenario 1
    w = client.post("/api/scenarios/excessive_s3_access/workflow/start", json={"idempotency_key": "p5-s1-001"}).json()
    wf = _wait_wf(client, w["workflow_id"])
    assert wf["status"] == "COMPLETED"
    run_id = wf["run_id"]

    # Reset preview & idempotent execute
    prv = client.post("/api/lab/reset/preview", json={"reactivate_keys": True}).json()
    assert prv["active_run"]["run_id"] == run_id

    body = {
        "idempotency_key": "p5-rst-001",
        "operation_token": prv["operation_token"],
        "approved_by": "alice",
        "acknowledge": True,
        "reactivate_keys": True,
    }
    res1 = client.post("/api/lab/reset", json=body)
    assert res1.status_code == 200
    r1 = res1.json()
    assert r1["status"] == "SUCCEEDED"
    assert r1["outcome"] == "RESET_VERIFIED"
    assert r1["baseline_verified"] is True
    assert r1["active_scenario_cleared"] is True
    assert r1["archived_run"]["archived_run"] == run_id

    # Idempotent replay returns exact same reset_id
    res2 = client.post("/api/lab/reset", json=body)
    assert res2.status_code == 200
    assert res2.json()["reset_id"] == r1["reset_id"]

    # Verify persisted 11 stages via GET /api/lab/reset/{reset_id}
    persisted = client.get(f"/api/lab/reset/{r1['reset_id']}").json()
    assert persisted["reset_status"] == "COMPLETED"
    assert persisted["outcome"] == "RESET_VERIFIED"
    for stg in RESET_STAGES:
        assert persisted["stage_states"][stg]["status"] == "COMPLETED"

    # Global lab context cleared back to verified baseline, while history stays intact!
    ctx = client.get("/api/lab/context").json()
    assert ctx["active_run_id"] is None
    assert ctx["active_workflow_id"] is None
    assert ctx["lab_health"] == "BASELINE_VERIFIED"
    assert len(client.get("/api/scenarios/excessive_s3_access/history").json()) == 1

    # Consecutive zero-op reset still runs all verification checks cleanly
    res3 = client.post(
        "/api/lab/reset",
        json={"idempotency_key": "p5-rst-002", "approved_by": "alice", "acknowledge": True, "reactivate_keys": True},
    )
    assert res3.status_code == 200
    assert res3.json()["outcome"] == "RESET_VERIFIED"
    assert client.get(f"/api/lab/reset/{res3.json()['reset_id']}").json()["baseline_verified"] is True


def test_restored_unverified_bug_fixed_blocks_activation_until_reverified(aws, monkeypatch):  # noqa: F811
    c, adapter = aws
    from app.services import lab_reset

    # Activate Scenario 1
    prv_s1 = c.post("/api/scenarios/excessive_s3_access/preview").json()
    r = c.post(
        "/api/scenarios/excessive_s3_access/run",
        json={"operation_token": prv_s1["operation_token"], "approved_by": "t", "acknowledge": True},
    )
    assert r.status_code == 200
    run_id = r.json()["run_id"]

    # Make live service verification probe unavailable (UNKNOWN -> RESTORED_UNVERIFIED)
    from app.adapters.fixture import ProbeResult
    monkeypatch.setattr(adapter, "probe", lambda spec: ProbeResult("NO_TEST_CREDENTIALS", "no designated profile", source="test"))
    r_prv = c.post("/api/lab/reset/preview", json={}).json()
    rst = c.post(
        "/api/lab/reset",
        json={"idempotency_key": "rst-unv-1", "operation_token": r_prv["operation_token"], "approved_by": "op", "acknowledge": True},
    ).json()
    assert rst["status"] == "RESTORED_UNVERIFIED"
    assert rst["outcome"] == "RESTORED_UNVERIFIED"
    assert rst["baseline_verified"] is False
    # Archived cleanly WITH honest unverified status (NOT archived as verified=True!)
    assert rst["archived_run"]["archived_run"] == run_id
    assert rst["archived_run"]["baseline_verified"] is False

    # Persistent lab recovery stays REQUIRED even with ZERO active run, blocking next workflow/start!
    ctx = c.get("/api/lab/context").json()
    assert ctx["active_run_id"] is None
    assert ctx["lab_health"] == "RECOVERY_REQUIRED"
    assert ctx["mutation_eligibility"]["can_start_workflow"] is False

    blocked = c.post("/api/scenarios/risky_role_assumption/workflow/start", json={"idempotency_key": "blk-unv-1"})
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "recovery_required"

    # Restoring probe visibility lets read-only Baseline Reverify clear recovery safely WITHOUT repeating mutations!
    monkeypatch.undo()
    reverify = c.post("/api/lab/baseline/reverify", json={"reason": "probes restored"})
    assert reverify.status_code == 200
    assert reverify.json()["verified"] is True
    assert c.get("/api/lab/context").json()["lab_health"] == "BASELINE_VERIFIED"
    assert c.get("/api/lab/context").json()["mutation_eligibility"]["can_start_workflow"] is True


def test_mark_recovery_persists_without_active_run(client: TestClient):
    assert client.get("/api/lab/context").json()["active_run_id"] is None
    scenario_workspace.mark_recovery("manual_check", "drift detected with zero active run")

    ctx = client.get("/api/lab/context").json()
    assert ctx["lab_health"] == "RECOVERY_REQUIRED"
    assert "drift detected" in ctx["recovery"]["reason"]

    # Blocked from normal start, permitted to reset
    blk = client.post("/api/scenarios/excessive_s3_access/workflow/start", json={"idempotency_key": "blk-no-run-1"})
    assert blk.status_code == 409
    assert blk.json()["error"]["code"] == "recovery_required"

    # Authorized reset clears lab-level recovery even when active_run is None
    rst = client.post("/api/lab/reset", json={"idempotency_key": "clr-no-run-1", "approved_by": "op", "acknowledge": True})
    assert rst.status_code == 200 and rst.json()["outcome"] == "RESET_VERIFIED"
    assert client.get("/api/lab/context").json()["lab_health"] == "BASELINE_VERIFIED"


def test_coordinated_reset_during_paused_workflow_and_dry_run_block(tmp_path):
    from app.adapters.fixture import FixtureLab

    class _PausedAwsAdapter(FixtureLab):
        def validate_operator(self):
            return {"status": "PASS", "account": "111122223333", "caller_arn": "arn:aws:iam::111122223333:user/op", "detail": "ok"}

        def identity_checks(self, refresh: bool = False):
            return [
                {"check": "Operator identity", "status": "PASS", "detail": "ok"},
                {"check": "Test profile reports -> lab-reports-user", "status": "PASS", "detail": "ok"},
                {"check": "Test profile document -> lab-document-user", "status": "PASS", "detail": "ok"},
            ]

        def monitoring_health(self):
            return {
                "mode": "aws", "status": "PASS", "checks": [],
                "identity_status": "PASS", "identity_checks": self.identity_checks(),
            }

        def discover(self):
            env = super().discover()
            env.mode = "aws"
            env.account_id = "111122223333"
            env.region = "ap-southeast-2"
            return env

    cfg = Settings(
        mode="aws", aws_region="ap-southeast-2", allowed_account_id="111122223333",
        operator_user_name="op", operator_secret="sec-123", dry_run=False,
        sqs_queue_url="https://sqs.ap-southeast-2.amazonaws.com/111122223333/q",
        database_url=f"sqlite:///{(tmp_path / 'coord.db').as_posix()}",
        runtime_dir=tmp_path / "runtime", snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports", fixture_dir=Settings().fixture_dir, event_poll_enabled=False,
    )
    with TestClient(create_app(cfg, adapter=_PausedAwsAdapter(cfg)), headers={"X-AegisTwin-Client": "tests"}) as c:
        login = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "sec-123"}).json()
        c.headers["X-AegisTwin-CSRF"] = login["csrf_token"]

        # Start workflow without up-front authorization -> pauses at WAITING_FOR_ACTIVATION_AUTHORIZATION
        wf_id = c.post("/api/scenarios/excessive_s3_access/workflow/start", json={"idempotency_key": "paused-1"}).json()["workflow_id"]
        wf = _wait_wf(c, wf_id, {"WAITING_FOR_AUTHORIZATION"})
        assert wf["stage"] == "WAITING_FOR_ACTIVATION_AUTHORIZATION"

        # Preview discloses workflow reservation requires coordination
        r_prv = c.post("/api/lab/reset/preview", json={}).json()
        assert r_prv["requires_workflow_coordination"] is True

        # Uncoordinated reset is blocked
        uncoord = c.post(
            "/api/lab/reset",
            json={"idempotency_key": "rst-uncoord", "approved_by": "alice", "acknowledge": True, "coordinate_active_workflow": False},
        )
        assert uncoord.status_code == 409
        assert uncoord.json()["error"]["code"] == "workflow_in_progress"

        # Coordinated reset cancels waiting workflow cleanly, generates its terminal summary, and verifies baseline!
        coord = c.post(
            "/api/lab/reset",
            json={"idempotency_key": "rst-coord", "approved_by": "alice", "acknowledge": True, "coordinate_active_workflow": True},
        )
        assert coord.status_code == 200
        assert coord.json()["coordinated_workflow_id"] == wf_id
        assert coord.json()["outcome"] == "RESET_VERIFIED"
        wf_after = c.get(f"/api/workflows/{wf_id}").json()
        assert wf_after["status"] == "CANCELLED"
        assert wf_after["report_status"] == "READY"

        # Dry run fails closed for Live AWS reset
        from app.services.runtime import get_runtime
        get_runtime().settings.dry_run = True
        dry_blk = c.post("/api/lab/reset", json={"idempotency_key": "rst-dry-001", "approved_by": "alice", "acknowledge": True})
        assert dry_blk.status_code == 409
        assert dry_blk.json()["error"]["code"] == "dry_run_blocked"


def test_cli_reset_zero_op_baseline_still_verifies_and_archives(client: TestClient):
    root = Path(__file__).resolve().parents[2]
    if str(root / "scripts") not in sys.path:
        sys.path.insert(0, str(root / "scripts"))
    import reset_lab

    # Activate Scenario 4 and reset IAM manually to baseline while leaving Scenario 4 run active (zero-op scenario)
    w = client.post("/api/scenarios/abnormal_data_collection/workflow/start", json={"idempotency_key": "s4-cli-001"}).json()
    wf = _wait_wf(client, w["workflow_id"])
    assert wf["status"] == "COMPLETED"

    # Simulate already_baseline=True preview with an active run still present:
    class _ClientAdapter:
        def open(self, req):
            import urllib.parse
            path = urllib.parse.urlparse(req.full_url).path
            hdrs = dict(req.headers)
            if req.data:
                r = client.post(path, content=req.data, headers=hdrs)
            else:
                r = client.get(path, headers=hdrs)
            assert r.status_code < 400, r.text
            class _Resp:
                def __enter__(self_inner): return self_inner
                def __exit__(self_inner, *a): return False
                def read(self_inner): return r.content
            return _Resp()

    # Clear containment manually via adapter to make preview["already_baseline"] == True while run stays active
    from app.services.runtime import get_runtime
    from app.services.lab_reset import reset_ops
    rt = get_runtime()
    ops = reset_ops(rt.environment(fresh=True), rt.lab, True)
    rt.adapter.apply_changes(ops)
    rt.environment(fresh=True)

    prv = client.post("/api/lab/reset/preview", json={}).json()
    assert prv["already_baseline"] is True
    assert client.get("/api/lab/context").json()["active_run_id"] == wf["run_id"]

    # CLI reset MUST NOT exit early; it must verify, finalize, and archive the active run!
    res = reset_lab.execute_cli_reset(
        _ClientAdapter(), "http://testserver", reactivate=True, approved_by="cli-op", auto_confirm=True
    )
    assert res["outcome"] == "RESET_VERIFIED"
    assert res["active_scenario_cleared"] is True
    assert client.get("/api/lab/context").json()["active_run_id"] is None


def test_rollback_vs_reset_distinction_and_workflow_guard(client: TestClient):
    w = client.post("/api/scenarios/excessive_s3_access/workflow/start", json={"idempotency_key": "rb-s1-001"}).json()
    wf = _wait_wf(client, w["workflow_id"])
    run_id = wf["run_id"]

    # Preview and execute Rollback -> returns active run to ROLLED_BACK pre-remediation state (not baseline!)
    rb_prv = client.post(f"/api/scenarios/excessive_s3_access/rollback/preview", json={"run_id": run_id}).json()
    rb = client.post(
        "/api/scenarios/excessive_s3_access/rollback",
        json={"run_id": run_id, "operation_token": rb_prv["operation_token"], "approved_by": "alice", "acknowledge": True},
    )
    assert rb.status_code == 200
    assert rb.json()["run_status"] == "ROLLED_BACK"
    # Active scenario stays active until Reset!
    ctx = client.get("/api/lab/context").json()
    assert ctx["active_run_id"] == run_id
    assert ctx["lab_health"] == "SCENARIO_ACTIVE"
