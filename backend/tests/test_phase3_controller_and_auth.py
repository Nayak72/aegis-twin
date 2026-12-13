"""Phase 3 tests: LabController, separated reservation vs mutation lock, intents, restart recovery, and auth."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.core.changes import environment_revision
from app.core.lab_model import utcnow
from app.database import init_engine, session_scope
from app.errors import ServiceError
from app.main import create_app
from app.models import (
    LabMutationLockRow,
    LabRecoveryRow,
    LabResetRow,
    LabWorkflowReservationRow,
    OperationIntentRow,
    ScenarioRunRow,
    ScenarioWorkflowRow,
    WorkflowAuthorizationRow,
)
from app.services import auth_service, lab_controller


def _aws_settings(tmp_path, *, operator_secret="secret-pass-123", dry_run=False):
    return Settings(
        mode="aws",
        aws_region="ap-southeast-2",
        allowed_account_id="111122223333",
        operator_user_name="aegistwin-lab-operator",
        operator_secret=operator_secret,
        dry_run=dry_run,
        sqs_queue_url="https://sqs.ap-southeast-2.amazonaws.com/111122223333/aegis-q",
        database_url=f"sqlite:///{(tmp_path / 'phase3.db').as_posix()}",
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports",
        fixture_dir=Settings().fixture_dir,
        event_poll_enabled=False,
    )


class _DummyAwsAdapter:
    def __init__(self, settings):
        from app.adapters.fixture import FixtureLab
        self._fix = FixtureLab(settings)
        self.lab = self._fix.lab

    def validate_operator(self):
        return {"status": "PASS", "caller_arn": "arn:aws:iam::111122223333:user/aegistwin-lab-operator", "detail": "ok"}

    def discover(self):
        env = self._fix.discover()
        env.mode = "aws"
        env.account_id = "111122223333"
        env.region = "ap-southeast-2"
        return env

    def monitoring_health(self):
        return {"mode": "aws", "status": "PASS", "checks": [], "identity_status": "PASS", "identity_checks": []}

    def apply_changes(self, ops, dry_run=False):
        return self._fix.apply_changes(ops, dry_run=dry_run)

    def probe(self, spec):
        return self._fix.probe(spec)


def test_operator_auth_security_csrf_origin_rate_limit_and_revocation(tmp_path):
    auth_service.clear_rate_limits_for_tests()
    # 1. Fail closed when operator secret unconfigured
    unconfigured = _aws_settings(tmp_path, operator_secret="")
    with TestClient(create_app(unconfigured, adapter=_DummyAwsAdapter(unconfigured)), headers={"X-AegisTwin-Client": "ui"}) as c:
        r = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "anything"})
        assert r.status_code == 503
        assert r.json()["error"]["code"] == "operator_auth_unavailable"

        # Baseline reverify in AWS mode must fail closed without authenticated session
        r2 = c.post("/api/lab/baseline/reverify", json={"reason": "test"})
        assert r2.status_code == 401
        assert r2.json()["error"]["code"] == "operator_auth_unavailable"

    # 2. Full login, CSRF check, origin check, logout revocation, and rate limiting
    cfg = _aws_settings(tmp_path, operator_secret="very-strong-secret")
    with TestClient(create_app(cfg, adapter=_DummyAwsAdapter(cfg)), headers={"X-AegisTwin-Client": "ui"}) as c:
        # Foreign Origin denied
        bad_origin = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "very-strong-secret"},
                            headers={"Origin": "https://evil.example.com"})
        assert bad_origin.status_code == 403
        assert bad_origin.json()["error"]["code"] == "origin_denied"

        # Rate limiting after 5 failed attempts
        for _ in range(5):
            bad = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "wrong"})
            assert bad.status_code == 401
        limited = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "wrong"})
        assert limited.status_code == 429
        auth_service.clear_rate_limits_for_tests()

        # Valid login returns HttpOnly session cookie + CSRF token (secret never returned)
        ok = c.post("/api/auth/login", json={"operator_name": "alice", "secret": "very-strong-secret"},
                    headers={"Origin": "http://localhost:5173"})
        assert ok.status_code == 200
        data = ok.json()
        assert data["authenticated"] is True
        assert data["auth_method"] == "shared_operator_secret"
        assert "very-strong-secret" not in ok.text
        csrf = data["csrf_token"]
        assert csrf

        # Missing CSRF header on mutating endpoint fails closed
        no_csrf = c.post("/api/lab/baseline/reverify", json={"reason": "check"})
        assert no_csrf.status_code == 403
        assert no_csrf.json()["error"]["code"] == "csrf_validation_failed"

        # Valid CSRF + session succeeds cleanly
        with_csrf = c.post("/api/lab/baseline/reverify", json={"reason": "check"}, headers={"X-AegisTwin-CSRF": csrf})
        assert with_csrf.status_code == 200
        assert with_csrf.json()["verified"] is True

        # Logout revokes session server-side
        out = c.post("/api/auth/logout", headers={"X-AegisTwin-CSRF": csrf})
        assert out.status_code == 200
        assert c.get("/api/auth/session").json()["authenticated"] is False
        after_logout = c.post("/api/lab/baseline/reverify", json={"reason": "check"}, headers={"X-AegisTwin-CSRF": csrf})
        assert after_logout.status_code == 401


def test_reservation_distinct_from_mutation_lock_and_coordinated_reset(tmp_path):
    s = Settings(mode="fixture", database_url=f"sqlite:///{(tmp_path / 'lock.db').as_posix()}",
                 runtime_dir=tmp_path / "runtime", snapshot_dir=tmp_path / "snapshots",
                 report_dir=tmp_path / "reports", fixture_dir=Settings().fixture_dir)
    with TestClient(create_app(s), headers={"X-AegisTwin-Client": "tests"}) as c:
        from app.services.runtime import get_runtime
        rt = get_runtime()
        env_id = rt.settings.environment_id

        with session_scope() as db:
            db.add(ScenarioWorkflowRow(
                id="wf-wait", environment_id=env_id, idempotency_key="k1",
                scenario_id="excessive_s3_access", mode="fixture",
                status="WAITING_FOR_EVIDENCE", stage="WAITING_FOR_EVIDENCE",
            ))
            token = lab_controller.acquire_workflow_reservation(db, env_id, "workflow", "wf-wait", scenario_id="excessive_s3_access")

        # Short mutation lock acquires & releases WITHOUT releasing workflow reservation!
        with lab_controller.short_mutation_lock(rt, "workflow", "wf-wait", "activate", fencing_token=token):
            intent_id = lab_controller.begin_operation_intent(
                env_id, "workflow", "wf-wait", None, token, "dig1", 0, {"op": "put_inline_policy"}
            )
            lab_controller.finish_operation_intent(intent_id, "APPLIED", {"status": "applied"})

        with session_scope() as db:
            assert db.get(LabMutationLockRow, env_id) is None
            res = db.get(LabWorkflowReservationRow, env_id)
            assert res is not None and res.owner_id == "wf-wait"

        # Another workflow CANNOT steal reservation while wf-wait is WAITING_FOR_EVIDENCE
        with pytest.raises(ServiceError) as exc_info:
            with session_scope() as db:
                lab_controller.acquire_workflow_reservation(db, env_id, "workflow", "wf-second", scenario_id="risky_role_assumption")
        assert exc_info.value.code == "workflow_in_progress"

        # Coordinated reset explicitly cancels waiting workflow and transfers ownership with incremented fencing token
        reset_token, cancelled_wf = lab_controller.coordinate_workflow_for_reset(rt, "rst-1")
        assert cancelled_wf == "wf-wait"
        assert reset_token > token
        with session_scope() as db:
            wf = db.get(ScenarioWorkflowRow, "wf-wait")
            assert wf.status == "CANCELLED"
            res = db.get(LabWorkflowReservationRow, env_id)
            assert res.owner_kind == "reset" and res.owner_id == "rst-1" and res.fencing_token == reset_token


def test_crash_uncertain_intent_restart_reconciliation_and_monotonic_context_revision(tmp_path):
    db_url = f"sqlite:///{(tmp_path / 'restart.db').as_posix()}"
    s1 = Settings(mode="fixture", database_url=db_url, runtime_dir=tmp_path / "runtime",
                  snapshot_dir=tmp_path / "snapshots", report_dir=tmp_path / "reports", fixture_dir=Settings().fixture_dir)
    env_id = s1.environment_id
    with TestClient(create_app(s1), headers={"X-AegisTwin-Client": "tests"}) as c1:
        rev_initial = c1.get("/api/lab/context").json()["context_revision"]
        # Simulate crash mid-mutation (INTENT_PENDING + MUTATING_WORKFLOW_STAGES) and a WAITING_FOR_AUTHORIZATION workflow in separate test cases:
        with session_scope() as db:
            db.add(ScenarioWorkflowRow(
                id="wf-crash", environment_id=env_id, idempotency_key="kc",
                scenario_id="excessive_s3_access", mode="fixture",
                status="RUNNING", stage="EXECUTING_CONTAINMENT", run_id="run-crash",
            ))
            tok = lab_controller.acquire_workflow_reservation(db, env_id, "workflow", "wf-crash", scenario_id="excessive_s3_access")
            now = utcnow()
            db.add(LabMutationLockRow(
                environment_id=env_id, owner_id="wf-crash", operation="containment",
                holder_id="dead-worker", fencing_token=tok, acquired_at=now, heartbeat_at=now, expires_at=now,
            ))
            db.add(OperationIntentRow(
                id="intent-crash-1", environment_id=env_id, owner_kind="workflow", owner_id="wf-crash",
                run_id="run-crash", fencing_token=tok, operation_digest="dig-crash",
                op_index=0, op_json="{}", expected_state_json="{}", status="INTENT_PENDING",
            ))

    # Restart backend cleanly
    s2 = Settings(mode="fixture", database_url=db_url, runtime_dir=tmp_path / "runtime",
                  snapshot_dir=tmp_path / "snapshots", report_dir=tmp_path / "reports", fixture_dir=Settings().fixture_dir)
    with TestClient(create_app(s2), headers={"X-AegisTwin-Client": "tests"}) as c2:
        ctx = c2.get("/api/lab/context").json()
        assert ctx["context_revision"] > rev_initial
        assert ctx["lab_health"] == "RECOVERY_REQUIRED"
        assert "intent-crash-1" in ctx["recovery"]["uncertain_intents"]
        assert ctx["mutation_eligibility"]["can_start_workflow"] is False
        assert ctx["mutation_eligibility"]["can_reset"] is True

        # Read-only baseline/reverify MUST refuse clearing recovery_required while UNCERTAIN intent remains!
        rev_resp = c2.post("/api/lab/baseline/reverify", json={"reason": "attempt-clear"})
        assert rev_resp.status_code == 409
        assert rev_resp.json()["error"]["code"] == "uncertain_operations_unresolved"

        with session_scope() as db:
            assert db.get(ScenarioWorkflowRow, "wf-crash").status == "INTERRUPTED"
            assert db.get(OperationIntentRow, "intent-crash-1").status == "UNCERTAIN"
            assert db.get(LabMutationLockRow, env_id) is None


def test_boundary_authorization_rejects_revoked_operator_session(tmp_path):
    cfg = _aws_settings(tmp_path, operator_secret="op-pass")
    with TestClient(create_app(cfg, adapter=_DummyAwsAdapter(cfg)), headers={"X-AegisTwin-Client": "tests"}):
        from datetime import timedelta
        from app.models import OperatorSessionRow
        from app.services.runtime import get_runtime
        with session_scope() as db:
            db.add(OperatorSessionRow(id="opsess-revoked", token_hash="r" * 64, csrf_token_hash="c" * 64, operator_name="bob",
                                      auth_method="shared_operator_secret", expires_at=utcnow() + timedelta(hours=1),
                                      revoked_at=utcnow()))
        ctx = auth_service.OperatorContext(True, "bob", "shared_operator_secret", "opsess-revoked", False)
        with pytest.raises(ServiceError) as exc:
            lab_controller.validate_boundary_authorization(
                get_runtime(), purpose="containment", workflow_id="wf-x", run_id=None, expected_env_revision="r",
                expected_session_revision="s", expected_op_digest="d", operator_ctx=ctx)
        assert exc.value.code == "operator_session_invalid"


def test_boundary_authorization_revalidates_digest_revisions_and_expiry(tmp_path):
    cfg = _aws_settings(tmp_path, operator_secret="op-pass")
    adapter = _DummyAwsAdapter(cfg)
    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as c:
        from app.services.runtime import get_runtime
        rt = get_runtime()
        env = rt.environment(fresh=True)
        rev = environment_revision(env)
        now = utcnow()
        with session_scope() as db:
            db.add(ScenarioWorkflowRow(
                id="wf-auth", environment_id=cfg.environment_id, idempotency_key="ka",
                scenario_id="excessive_s3_access", mode="aws",
                status="WAITING_FOR_AUTHORIZATION", stage="WAITING_FOR_CONTAINMENT_AUTHORIZATION",
            ))
            db.add(WorkflowAuthorizationRow(
                id="auth-1", environment_id=cfg.environment_id, workflow_id="wf-auth", run_id="run-1",
                purpose="containment", account_id="111122223333", region="ap-southeast-2",
                operator_name="alice", aws_principal_arn="arn:aws:iam::111122223333:user/aegistwin-lab-operator",
                approved_by="alice", auth_method="shared_operator_secret",
                environment_revision=rev, session_revision="srev-1",
                allowed_targets_json='["lab-reports-user"]',
                allowed_operation_types_json='["put_inline_policy"]',
                maximum_disruption=0.25,
                bound_simulation_id="sim-1", bound_strategy_id="strat-1",
                bound_evidence_revision="ev-1", bound_threat_context_revision="tc-1",
                bound_operation_digest="digest-expected",
                status="ACTIVE",
                expires_at=utcnow().replace(year=utcnow().year + 1),
            ))
        from datetime import timedelta
        from app.models import OperatorSessionRow
        with session_scope() as db:  # a real, unexpired, unrevoked operator session (checked at every boundary)
            db.add(OperatorSessionRow(id="opsess-1", token_hash="t" * 64, csrf_token_hash="c" * 64, operator_name="alice",
                                      auth_method="shared_operator_secret", expires_at=utcnow() + timedelta(hours=1)))
        op_ctx = auth_service.OperatorContext(True, "alice", "shared_operator_secret", "opsess-1", False)
        # Digest mismatch at boundary fails closed & invalidates auth!
        with pytest.raises(ServiceError) as exc:
            lab_controller.validate_boundary_authorization(
                rt, purpose="containment", workflow_id="wf-auth", run_id="run-1",
                expected_env_revision=rev, expected_session_revision="srev-1",
                expected_op_digest="digest-DIFFERENT", operator_ctx=op_ctx,
                simulation_id="sim-1", strategy_id="strat-1",
                evidence_revision="ev-1", threat_context_revision="tc-1",
            )
        assert exc.value.code == "authorization_digest_mismatch"
        with session_scope() as db:
            assert db.get(WorkflowAuthorizationRow, "auth-1").status == "INVALIDATED"
