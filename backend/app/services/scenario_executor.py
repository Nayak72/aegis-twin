"""Universal mode-independent 18-stage workflow orchestrator driven by LabController.

Supports exactly two execution modes:
- 'fixture': Offline deterministic Firebase model & simulated containment/verification (zero cloud calls).
- 'firebase': Live Firebase Spark discovery, scoped operator + server-side authorization,
  instrumented Firebase/Document Service evidence wait, allowlisted entitlement containment under
  write-ahead OperationIntent journaling, and independent non-admin token verification.
"""
from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from datetime import datetime, timedelta

from sqlalchemy import select

from ..core import scoring
from ..core.changes import apply_ops, describe_op, environment_revision, results_match_operations
from ..core.dependencies import evaluate_services
from ..core.lab_model import as_utc, utcnow
from ..core.safety import SafetyError, approval_expiry, new_token, validate_ops, validate_project
from ..database import session_scope
from ..errors import ServiceError, bad_request, conflict, not_found
from ..models import (
    ActionRow,
    IncidentRow,
    ScenarioRunRow,
    ScenarioWorkflowRow,
    SimulationRow,
    WorkflowAuthorizationRow,
    WorkflowPreviewRow,
)
from ..schemas import ChangeOp, ScenarioApproveRequest, ScenarioRunRequest, VerifyRequest
from . import auth_service, containment_scope, incident_service as inc, lab_controller, report_service
from . import live_evidence_gate, live_evidence_wait, scenario_service, scenario_workspace as ws
from .workflow_models import (
    REAUTHORIZABLE_ERRORS,
    ACTIVE_WORKFLOW_STATUSES,
    TERMINAL_WORKFLOW_STATUSES,
    compute_progress_pct,
    initial_stage_states,
    validate_stage_transition,
)

log = logging.getLogger("aegistwin.executor")

_workers_lock = threading.Lock()
_active_workers: set[str] = set()
_worker_threads: dict[str, threading.Thread] = {}
_wake_events: dict[str, threading.Event] = {}
_shutdown_requested = False


def reset_worker_shutdown() -> None:
    global _shutdown_requested
    with _workers_lock:
        _shutdown_requested = False


def shutdown_workers(timeout: float = 3.0) -> None:
    """Signal waiting workflow threads to yield cleanly for server shutdown and join them briefly."""
    global _shutdown_requested
    with _workers_lock:
        _shutdown_requested = True
        events = list(_wake_events.values())
        threads = list(_worker_threads.values())
    for ev in events:
        ev.set()
    for t in threads:
        if t.is_alive() and t is not threading.current_thread():
            t.join(timeout=timeout)


def _wake_event(workflow_id: str) -> threading.Event:
    with _workers_lock:
        ev = _wake_events.get(workflow_id)
        if ev is None:
            ev = threading.Event()
            _wake_events[workflow_id] = ev
        return ev


def _clear_worker_state(workflow_id: str) -> None:
    with _workers_lock:
        _active_workers.discard(workflow_id)
        _worker_threads.pop(workflow_id, None)
        _wake_events.pop(workflow_id, None)


def _redact(value, keys: list[str]):
    if isinstance(value, str):
        for k in keys:
            if k:
                value = value.replace(k, "[designated key]")
        return value
    if isinstance(value, list):
        return [_redact(v, keys) for v in value]
    if isinstance(value, dict):
        return {k: ("[designated key]" if k == "access_key_id" and v else _redact(v, keys)) for k, v in value.items()}
    return value


def get(workflow_id: str) -> dict:
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        if row is None:
            raise not_found("workflow")
        return lab_controller.serialize_workflow(row)


def latest(mode: str | None = None, scenario_id: str | None = None, environment_id: str | None = None) -> dict | None:
    with session_scope() as db:
        q = select(ScenarioWorkflowRow)
        if environment_id:
            q = q.where(ScenarioWorkflowRow.environment_id == environment_id)
        if mode:
            q = q.where(ScenarioWorkflowRow.mode == mode)
        if scenario_id:
            q = q.where(ScenarioWorkflowRow.scenario_id == scenario_id)
        row = db.scalars(q.order_by(ScenarioWorkflowRow.created_at.desc(), ScenarioWorkflowRow.id.desc()).limit(1)).first()
        return lab_controller.serialize_workflow(row) if row else None


def reconcile_interrupted() -> None:
    """Backward-compatible wrapper invoking controller reconciliation if called outside lifespan."""
    from .runtime import get_runtime
    try:
        lab_controller.reconcile_on_startup(get_runtime())
    except RuntimeError:
        pass


def _transition_stage(
    env_id: str,
    workflow_id: str,
    next_stage: str,
    *,
    stage_status: str = "RUNNING",
    wf_status: str | None = None,
    outcome: str | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    finish_prev_status: str = "COMPLETED",
    finish_prev_error: str | None = None,
    skipped_stages: tuple[str, ...] = (),
    **updates,
) -> dict:
    """Atomically validate & persist a workflow stage transition before proceeding."""
    now = utcnow()
    now_iso = now.isoformat()
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        if row is None:
            raise not_found("workflow")
        prev_stage = row.stage
        validate_stage_transition(prev_stage, next_stage)
        stages = json.loads(row.stage_states_json or "{}") or initial_stage_states()

        if prev_stage != next_stage and prev_stage in stages:
            prev_entry = stages[prev_stage]
            if prev_entry.get("status") in ("PENDING", "RUNNING"):
                prev_entry["status"] = finish_prev_status
                prev_entry["finished_at"] = now_iso
                if finish_prev_error:
                    prev_entry["error"] = finish_prev_error
                if prev_entry.get("started_at"):
                    try:
                        prev_entry["duration_ms"] = max(
                            0, round((now - as_utc(inc.parse_time(prev_entry["started_at"]))).total_seconds() * 1000)
                        )
                    except Exception:
                        pass

        for sk in skipped_stages:
            if sk in stages and stages[sk].get("status") == "PENDING":
                stages[sk]["status"] = "SKIPPED"
                stages[sk]["started_at"] = now_iso
                stages[sk]["finished_at"] = now_iso
                stages[sk]["duration_ms"] = 0

        entry = stages.setdefault(next_stage, {"status": stage_status, "started_at": now_iso, "finished_at": None, "duration_ms": None, "error": None})
        entry["status"] = stage_status
        if not entry.get("started_at") or prev_stage != next_stage:
            entry["started_at"] = now_iso
        if stage_status in ("COMPLETED", "SKIPPED", "FAILED", "BLOCKED", "CANCELLED"):
            entry["finished_at"] = now_iso
            if entry.get("started_at"):
                try:
                    entry["duration_ms"] = max(
                        0, round((now - as_utc(inc.parse_time(entry["started_at"]))).total_seconds() * 1000)
                    )
                except Exception:
                    pass
        if error_message:
            entry["error"] = error_message

        row.stage = next_stage
        row.stage_states_json = json.dumps(stages, default=str)
        if wf_status is not None:
            row.status = wf_status
        if outcome is not None:
            row.outcome = outcome
        if error_code is not None:
            row.error_code = error_code
        if error_message is not None:
            row.error_message = error_message
        for col_name in (
            "run_id",
            "simulation_id",
            "recommended_strategy_id",
            "executed_strategy_id",
            "environment_revision",
            "evidence_revision",
            "threat_context_revision",
            "session_context_revision",
            "dependency_revision",
            "security_status",
            "availability_status",
            "report_status",
            "report_revision_id",
            "recovery_required",
            "authorization_deadline_at",
        ):
            if col_name in updates:
                setattr(row, col_name, updates.pop(col_name))
        if updates:
            det = json.loads(row.details_json or "{}")
            det.update(updates)
            row.details_json = json.dumps(det, default=str)
        row.updated_at = now
        lab_controller.bump_context_revision(db, env_id)
        return lab_controller.serialize_workflow(row)


def _update_workflow_fields(env_id: str, workflow_id: str, **updates) -> None:
    now = utcnow()
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        if row is None:
            return
        for col_name in (
            "status",
            "outcome",
            "run_id",
            "simulation_id",
            "recommended_strategy_id",
            "executed_strategy_id",
            "environment_revision",
            "evidence_revision",
            "threat_context_revision",
            "session_context_revision",
            "dependency_revision",
            "security_status",
            "availability_status",
            "report_status",
            "report_revision_id",
            "recovery_required",
            "error_code",
            "error_message",
        ):
            if col_name in updates:
                setattr(row, col_name, updates.pop(col_name))
        if updates:
            det = json.loads(row.details_json or "{}")
            det.update(updates)
            row.details_json = json.dumps(det, default=str)
        row.updated_at = now
        lab_controller.bump_context_revision(db, env_id)


def _check_containment_code(rt) -> None:
    changed = getattr(rt.adapter, "containment_code_changed", None)
    if not rt.settings.is_fixture and changed and changed():
        raise conflict(
            "backend_restart_required",
            "Firebase containment code changed or is unavailable. Restart the backend after any active "
            "workflow finishes, then review the scenario again.",
        )


def _workflow_budget(rt, sc, plan):
    if rt.settings.is_fixture or not hasattr(rt.adapter, "workflow_budget"):
        return None
    changes = len(plan.get("restore", [])) + len(plan.get("setup", sc["setup_operations"]))
    return rt.adapter.workflow_budget(
        scenario_service.expected_activity_specs(sc), changes, plan.get("session_count", len(plan.get("sessions", [])))
    )


def preview(
    rt,
    scenario_id: str,
    *,
    operator_ctx: auth_service.OperatorContext | None = None,
    reenable_service_accounts: bool = True,
) -> dict:
    """Build a persisted activation and containment preview without changing Firebase."""
    _check_containment_code(rt)
    sc = ws._scenario(rt, scenario_id)
    env_id = rt.settings.environment_id
    env = rt.environment(fresh=True)
    plan = ws.stage_prepare_plan(rt, scenario_id, env)
    preconditions = scenario_service.live_preconditions(rt, sc) if not rt.settings.is_fixture else []
    if hasattr(rt.adapter, "monitoring_health"):
        import inspect

        mh_fn = rt.adapter.monitoring_health
        monitoring = mh_fn(detailed=True) if "detailed" in inspect.signature(mh_fn).parameters else mh_fn()
    else:
        monitoring = {"status": "PASS", "checks": []}
    if not rt.settings.is_fixture:
        from ..adapters.firebase_evidence import monitoring_health as firebase_monitoring_health
        collector = rt.log_poller
        monitoring = {**monitoring, **firebase_monitoring_health(
            rt.settings,
            last_poll_at=collector.last_poll_at if collector is not None and collector._running else None,
            last_error=collector.last_error if collector is not None else "Telemetry collector is not running",
        )}
    op_check = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "NOT_APPLICABLE", "caller_principal": None}

    blockers: list[dict] = []
    budget = _workflow_budget(rt, sc, plan)
    if budget and budget["remaining_ops"] < budget["estimated_ops"]:
        blockers.append({
            "code": "spark_quota_exceeded",
            "detail": f"This workflow needs an estimated {budget['estimated_ops']} local Firestore operations. "
                      f"Only {budget['remaining_ops']} remain outside the {budget['reset_reserve_ops']}-operation "
                      "recovery reserve. Retry after the daily budget resets.",
        })
    if not rt.settings.is_fixture:
        if rt.settings.dry_run:
            blockers.append({"code": "dry_run_blocked", "detail": "AEGIS_DRY_RUN=true fails closed in Live GCP mode; set AEGIS_DRY_RUN=false to authorize real mutations."})
        if op_check.get("status") != "PASS":
            blockers.append({"code": "operator_identity_invalid", "detail": op_check.get("detail") or "GCP operator principal failed validation."})
        for c in preconditions:
            if c.get("status") != "PASS":
                blockers.append({"code": "precondition_failed", "detail": c.get("detail") or c.get("check")})
        if env.guardrail_visibility not in ("complete", "standalone_no_org") or env.authorization_uncertainty():
            blockers.append({
                "code": "authorization_guardrails_unknown",
                "detail": "GCP IAM/hierarchy guardrails are incomplete; Live GCP execution fails closed as BLOCKED.",
            })
        if operator_ctx is None or not operator_ctx.authenticated:
            blockers.append({"code": "operator_session_required", "detail": "Sign in as an authenticated operator before starting Live GCP workflows."})

    with session_scope() as db:
        health, rec = lab_controller.derive_lab_health(db, env_id, rt)
        active = ws._active_row(db, env_id)
        if health in ("RECOVERY_REQUIRED", "BASELINE_UNVERIFIED"):
            blockers.append({"code": health.lower(), "detail": rec.get("reason") or f"Lab health is {health}; resolve via Reset or Baseline Reverify."})

    safety_checks: list[dict] = []
    try:
        safety_checks += validate_ops(plan["restore"], env, rt.lab, "reset")
        baseline = apply_ops(env, plan["restore"])
        safety_checks += validate_ops(plan["setup"], baseline, rt.lab, "scenario")
    except (SafetyError, ValueError) as exc:
        blockers.append({"code": "safety_rejected", "detail": str(exc)})
        safety_checks = []

    preview_id = f"prv-{secrets.token_hex(12)}"
    digest = containment_scope.operation_digest(plan["restore"] + plan["setup"])
    expires = utcnow() + timedelta(seconds=rt.settings.approval_ttl_seconds)
    env_rev = environment_revision(env)
    from .lab_reset import session_revision
    sess_rev = session_revision(plan["sessions"])

    disruption_disclosure = None
    if scenario_id == "abnormal_data_collection":
        disruption_disclosure = {
            "service": "Document Service",
            "expected_weight": 0.80,
            "reporting_weight": 0.20,
            "summary": (
                "Scenario 4 targets abuse of approved Document Service permissions. Containment may intentionally "
                "disrupt the legitimate Document Service (weighted 80% in dependency scoring) while keeping "
                "Reporting Service (20%) operational."
            ),
        }

    plan_payload = {
        "scenario_id": scenario_id,
        "project_id": rt.lab.project_id,
        "region": rt.lab.region,
        "environment_revision": env_rev,
        "session_revision": sess_rev,
        "session_count": len(plan["sessions"]),
        "previous_run": plan["previous_run"],
        "activation_digest": digest,
        "restore": [o.model_dump(mode="json") for o in plan["restore"]],
        "setup": [o.model_dump(mode="json") for o in plan["setup"]],
        "cutoff": plan["cutoff"].isoformat(),
        "reenable_service_accounts": reenable_service_accounts,
    }
    with session_scope() as db:
        db.add(
            WorkflowPreviewRow(
                id=preview_id,
                environment_id=env_id,
                kind="workflow",
                scenario_id=scenario_id,
                operator_session_id=operator_ctx.session_id if operator_ctx else None,
                preview_digest=digest,
                plan_json=json.dumps(plan_payload, default=str),
                expires_at=expires,
                created_at=utcnow(),
            )
        )

    out = {
        "preview_id": preview_id,
        "scenario_id": scenario_id,
        "scenario": ws._registry(rt).public(sc),
        "mode": rt.settings.mode,
        "mode_label": rt.settings.mode_label,
        "environment_id": env_id,
        "environment_revision": env_rev,
        "session_revision": sess_rev,
        "activation_digest": digest,
        "expires_at": expires.isoformat(),
        "eligible": len(blockers) == 0,
        "blockers": blockers,
        "workflow_budget": budget,
        "lab_health": health,
        "dry_run_blocked": (not rt.settings.is_fixture and rt.settings.dry_run),
        "requires_authorization": not rt.settings.is_fixture,
        "previous_run": plan["previous_run"],
        "active_run": ws.run_dict(active) if active else None,
        "will_archive_previous": bool(active),
        "baseline_restoration": [describe_op(o, env) for o in plan["restore"]],
        "scenario_setup": [describe_op(o, env) for o in plan["setup"]],
        "known_sessions": plan["session_exposure"],
        "notes": plan["notes"],
        "service_impact": [{"id": s["id"], "name": s["name"], "status": s["operational_status"]} for s in evaluate_services(env)],
        "preconditions": preconditions,
        "monitoring_health": monitoring,
        "guardrail_visibility": env.guardrail_visibility,
        "authorization_uncertainty": env.authorization_uncertainty(),
        "operator": op_check,
        "safety_checks": safety_checks,
        "default_containment_envelope": {
            "scope_mode": "activation_and_containment",
            "max_disruption": 1.0 if scenario_id == "abnormal_data_collection" else 0.30,
            # The scenario's own containment scope: affected identity, critical targets, setup targets and the roles /
            # resources its activity uses (Scenario 2 is contained on the assumed analytics role). Anything outside
            # this pauses at WAITING_FOR_CONTAINMENT_AUTHORIZATION.
            "allowed_targets": sorted(ws._scenario_scope(sc)),
            "allowed_operation_types": [
                "revoke_collection_entitlement",
                "restore_user_entitlements",
                "revoke_firebase_claim",
                "restore_firebase_claims",
                "restrict_firebase_sessions",
                "revoke_document_service_access",
                "set_firebase_user_enabled",
                "restore_firestore_rules",
            ],
        },
        "disruption_disclosure": disruption_disclosure,
    }
    return out


def start(
    rt,
    scenario_id: str,
    idempotency_key: str,
    *,
    operator_ctx: auth_service.OperatorContext | None = None,
    preview_id: str | None = None,
    approved_by: str | None = None,
    acknowledge: bool = False,
    scope_mode: str = "activation_and_containment",
    allowed_targets: list[str] | None = None,
    allowed_operation_types: list[str] | None = None,
    max_disruption: float | None = None,
    reenable_service_accounts: bool = True,
) -> dict:
    """Reserve exclusive lab workflow ownership atomically and start background execution (HTTP 202)."""
    sc = ws._scenario(rt, scenario_id)
    env_id = rt.settings.environment_id

    if not rt.settings.is_fixture:
        if operator_ctx is None or not operator_ctx.authenticated:
            raise ServiceError(401, "operator_session_required", "Authenticated operator session is required for Live GCP workflows.")
        if rt.settings.dry_run:
            raise conflict(
                "dry_run_blocked",
                "AEGIS_DRY_RUN=true fails closed in Live GCP mode. Review safety setup and set AEGIS_DRY_RUN=false before live execution.",
            )

    digest_payload = {
        "scenario_id": scenario_id,
        "mode": rt.settings.mode,
        "preview_id": preview_id,
        "scope_mode": scope_mode,
        "allowed_targets": sorted(allowed_targets or []),
        "allowed_operation_types": sorted(allowed_operation_types or []),
        "max_disruption": max_disruption,
        "reenable_service_accounts": reenable_service_accounts,
        "acknowledge": bool(acknowledge),
    }

    wf_id = f"wf-{secrets.token_hex(12)}"
    fencing_token = 0
    created = False

    with session_scope() as db:
        cached = lab_controller.reserve_idempotent(db, env_id, "workflow_start", idempotency_key, digest_payload)
        if cached is not None:
            existing_row = db.get(ScenarioWorkflowRow, cached["workflow_id"])
            return lab_controller.serialize_workflow(existing_row) if existing_row else cached
        # A workflow persisted with this key but without an idempotency record (crash between the two writes,
        # or a row restored by migration) is still the same intentional request: never start a second workflow.
        keyed = db.scalars(
            select(ScenarioWorkflowRow).where(
                ScenarioWorkflowRow.environment_id == env_id,
                ScenarioWorkflowRow.idempotency_key == idempotency_key,
            )
        ).first()
        if keyed is not None:
            if keyed.request_digest and keyed.request_digest != lab_controller.request_digest(digest_payload):
                raise conflict(
                    "idempotency_conflict",
                    "This idempotency key was already used with different request parameters.",
                    {"operation": "workflow_start", "resource_id": keyed.id},
                )
            return lab_controller.serialize_workflow(keyed)

        _check_containment_code(rt)
        lab_controller.assert_operation_eligible(db, env_id, rt, "workflow_start")
        fencing_token = lab_controller.acquire_workflow_reservation(
            db, env_id, "workflow", wf_id, scenario_id=scenario_id, holder_id="scenario-executor",
        )
        now = utcnow()
        init_stages = initial_stage_states()
        init_stages["VALIDATING_ENVIRONMENT"]["status"] = "RUNNING"
        init_stages["VALIDATING_ENVIRONMENT"]["started_at"] = now.isoformat()
        wf_row = ScenarioWorkflowRow(
            id=wf_id,
            environment_id=env_id,
            idempotency_key=idempotency_key,
            request_digest=lab_controller.request_digest(digest_payload),
            scenario_id=scenario_id,
            mode=rt.settings.mode,
            status="PENDING",
            stage="VALIDATING_ENVIRONMENT",
            stage_states_json=json.dumps(init_stages),
            fencing_token=fencing_token,
            details_json=json.dumps(
                {
                    "preview_id": preview_id,
                    "scope_mode": scope_mode,
                    "operator_name": operator_ctx.operator_name if operator_ctx else "fixture-operator",
                    "auth_method": operator_ctx.auth_method if operator_ctx else "fixture_local",
                    "operator_session_id": operator_ctx.session_id if operator_ctx else None,
                },
                default=str,
            ),
            created_at=now,
            updated_at=now,
        )
        db.add(wf_row)
        db.flush()
        # Immediate workflow-level report entry (supports run_id=null!)
        report_service.create_pending_revision(db, rt, wf_row)

        # In Live Firebase mode, if preview + explicit operator confirmation provided up front, store bounded server-side auth
        pjson = {}
        if not rt.settings.is_fixture and acknowledge and approved_by and preview_id:
            prv = db.get(WorkflowPreviewRow, preview_id)
            if prv is None or prv.environment_id != env_id or prv.scenario_id != scenario_id or as_utc(prv.expires_at) <= now:
                raise conflict("preview_invalid_or_expired", "Workflow preview is missing or expired; preview again.")
            pjson = json.loads(prv.plan_json)
            wf_details = json.loads(wf_row.details_json or "{}")
            wf_details["activation_plan"] = pjson
            wf_row.details_json = json.dumps(wf_details)
            op_check = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "PASS", "principal": ""}
            if op_check.get("status") != "PASS":
                raise ServiceError(403, "firebase_operator_invalid", op_check.get("detail") or "Firebase operator validation failed.")
            exp = now + timedelta(seconds=rt.settings.approval_ttl_seconds)
            principal = op_check.get("principal") or op_check.get("caller_principal") or ""
            db.add(
                WorkflowAuthorizationRow(
                    id=f"auth-{secrets.token_hex(10)}",
                    environment_id=env_id,
                    workflow_id=wf_id,
                    purpose="scenario_activation",
                    project_id=rt.settings.firebase_project_id,
                    account_id=rt.settings.firebase_project_id,
                    region=pjson["region"],
                    operator_session_id=operator_ctx.session_id if operator_ctx else None,
                    operator_name=operator_ctx.operator_name if operator_ctx else approved_by,
                    cloud_principal=principal,
                    aws_principal_arn=principal,
                    approved_by=approved_by,
                    auth_method=operator_ctx.auth_method if operator_ctx else "shared_operator_secret",
                    activation_digest=pjson["activation_digest"],
                    environment_revision=pjson["environment_revision"],
                    session_revision=pjson["session_revision"],
                    allowed_targets_json=json.dumps(allowed_targets or []),
                    allowed_operation_types_json=json.dumps(allowed_operation_types or []),
                    maximum_disruption=max_disruption,
                    details_json=json.dumps({"preview_id": preview_id, "scope_mode": scope_mode}),
                    status="ACTIVE",
                    expires_at=exp,
                )
            )
            if scope_mode == "activation_and_containment":
                db.add(
                    WorkflowAuthorizationRow(
                        id=f"auth-{secrets.token_hex(10)}",
                        environment_id=env_id,
                        workflow_id=wf_id,
                        purpose="containment",
                        project_id=rt.settings.firebase_project_id,
                        account_id=rt.settings.firebase_project_id,
                        region=pjson["region"],
                        operator_session_id=operator_ctx.session_id if operator_ctx else None,
                        operator_name=operator_ctx.operator_name if operator_ctx else approved_by,
                        cloud_principal=principal,
                        aws_principal_arn=principal,
                        approved_by=approved_by,
                        auth_method=operator_ctx.auth_method if operator_ctx else "shared_operator_secret",
                        environment_revision=pjson["environment_revision"],
                        session_revision=pjson["session_revision"],
                        allowed_targets_json=json.dumps(allowed_targets or []),
                        allowed_operation_types_json=json.dumps(allowed_operation_types or []),
                        maximum_disruption=max_disruption,
                        details_json=json.dumps({"envelope_only": True, "preview_id": preview_id}),
                        status="ACTIVE",
                        expires_at=exp,
                    )
                )

        if not rt.settings.is_fixture and hasattr(rt.adapter, "record_cloud_ops"):
            budget = _workflow_budget(rt, sc, pjson)
            options = {"estimated_ops": budget["estimated_ops"]} if budget else {}
            allowed, reason = rt.adapter.record_cloud_ops("run", 1, **options)
            if not allowed:
                raise ServiceError(429, "spark_quota_exceeded", reason)
        view = lab_controller.serialize_workflow(wf_row)
        lab_controller.save_idempotent(
            db, env_id, "workflow_start", idempotency_key, digest_payload, wf_id, view, status_code=202,
        )
        lab_controller.bump_context_revision(db, env_id)
        created = True

    if created:
        _spawn_worker(rt, scenario_id, wf_id, fencing_token, operator_ctx)
    return get(wf_id)


def _spawn_worker(
    rt,
    scenario_id: str,
    workflow_id: str,
    fencing_token: int,
    operator_ctx: auth_service.OperatorContext | None,
    *,
    resume_from_stage: str | None = None,
) -> None:
    with _workers_lock:
        if workflow_id in _active_workers or _shutdown_requested:
            return
        _active_workers.add(workflow_id)
        t = threading.Thread(
            target=_perform_worker,
            args=(rt, scenario_id, workflow_id, fencing_token, operator_ctx, resume_from_stage),
            name=f"aegistwin-wf-{workflow_id[:8]}",
            daemon=True,
        )
        _worker_threads[workflow_id] = t
    t.start()


def resume_workflow(rt, workflow_id: str) -> None:
    """Registered startup resumption handler for safe read/wait stages (never re-runs mutations)."""
    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None or wf.status in TERMINAL_WORKFLOW_STATUSES:
            return
        details = json.loads(wf.details_json or "{}")
        sess_id = details.get("operator_session_id")
        sess_valid = auth_service.session_is_active(sess_id) if sess_id else True
        op_ctx = auth_service.OperatorContext(
            authenticated=sess_valid,
            operator_name=details.get("operator_name") or "resumed-operator",
            auth_method=details.get("auth_method") or ("fixture_local" if wf.mode == "fixture" else "shared_operator_secret"),
            session_id=sess_id,
            is_simulated=(wf.mode == "fixture"),
        )
        _spawn_worker(rt, wf.scenario_id, wf.id, wf.fencing_token, op_ctx, resume_from_stage=wf.stage)


def watch_auth_wait(rt, workflow_id: str) -> None:
    """Watch restored WAITING_FOR_AUTHORIZATION deadline after a restart so workflows never hang indefinitely."""
    def _watch():
        env_id = rt.settings.environment_id
        ev = _wake_event(workflow_id)
        while not _shutdown_requested:
            with session_scope() as db:
                wf = db.get(ScenarioWorkflowRow, workflow_id)
                if wf is None or wf.status != "WAITING_FOR_AUTHORIZATION":
                    return
                deadline = as_utc(wf.authorization_deadline_at)
                has_run = bool(wf.run_id)
            if deadline is None:
                return
            remaining = (deadline - utcnow()).total_seconds()
            if remaining <= 0:
                _finalize_terminal(
                    rt, env_id, workflow_id, status="TIMED_OUT", outcome="TIMED_OUT",
                    error_code="authorization_timed_out",
                    error_message="Operator authorization wait deadline elapsed after restart.",
                    stage_status="FAILED", recovery_required=has_run,
                )
                with session_scope() as db:
                    lab_controller.release_workflow_reservation(db, env_id, workflow_id)
                return
            ev.wait(min(remaining, 2.0))
            if ev.is_set():
                ev.clear()

    threading.Thread(target=_watch, name=f"aegistwin-authwatch-{workflow_id[:8]}", daemon=True).start()


lab_controller.register_resume_handler(resume_workflow)
lab_controller.register_auth_wait_handler(watch_auth_wait)


def _perform_worker(
    rt,
    scenario_id: str,
    workflow_id: str,
    fencing_token: int,
    operator_ctx: auth_service.OperatorContext | None,
    resume_from_stage: str | None,
) -> None:
    env_id = rt.settings.environment_id
    keep_reservation_for_pause = False
    try:
        keep_reservation_for_pause = bool(
            _perform_stages(rt, scenario_id, workflow_id, fencing_token, operator_ctx, resume_from_stage=resume_from_stage)
        )
    except ServiceError as exc:
        if exc.code == "workflow_cancelled":
            _finalize_terminal(rt, env_id, workflow_id, status="CANCELLED", outcome="CANCELLED",
                               error_code="workflow_cancelled", error_message=exc.message, stage_status="CANCELLED")
        elif exc.code == "authorization_timed_out":
            with session_scope() as db:
                cur = db.get(ScenarioWorkflowRow, workflow_id)
                has_run = bool(cur and cur.run_id)
            _finalize_terminal(rt, env_id, workflow_id, status="TIMED_OUT", outcome="TIMED_OUT",
                               error_code="authorization_timed_out", error_message=exc.message,
                               stage_status="FAILED", recovery_required=has_run)
        elif exc.code == "ownership_lost":
            log.info("workflow %s yielded ownership cleanly", workflow_id)
            keep_reservation_for_pause = True  # already transferred or released by coordinator
        else:
            _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                               error_code=exc.code, error_message=exc.message, stage_status="FAILED")
    except Exception as exc:  # noqa: BLE001
        log.exception("unhandled workflow failure for %s", workflow_id)
        _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                           error_code="workflow_error", error_message=f"{type(exc).__name__}: {exc}"[:500], stage_status="FAILED")
    finally:
        if not keep_reservation_for_pause:
            with session_scope() as db:
                lab_controller.release_workflow_reservation(db, env_id, workflow_id, fencing_token=fencing_token)
            lab_controller.clear_cancel_event(workflow_id)
        _clear_worker_state(workflow_id)


def _finalize_terminal(
    rt,
    env_id: str,
    workflow_id: str,
    *,
    status: str,
    outcome: str,
    error_code: str | None = None,
    error_message: str | None = None,
    stage_status: str = "FAILED",
    recovery_required: bool | None = None,
    **detail_updates,
) -> None:
    rec_run_id = None
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        if row is None or row.status in TERMINAL_WORKFLOW_STATUSES:
            return
        rec_run_id = row.run_id
        stages = json.loads(row.stage_states_json or "{}")
        if row.stage in stages and stages[row.stage].get("status") in ("PENDING", "RUNNING"):
            stages[row.stage]["status"] = stage_status
            stages[row.stage]["finished_at"] = utcnow().isoformat()
            if error_message:
                stages[row.stage]["error"] = error_message
        row.stage_states_json = json.dumps(stages)
        if detail_updates:
            details = json.loads(row.details_json or "{}")
            details.update(detail_updates)
            row.details_json = json.dumps(details, default=str)
        # Keep status non-terminal while transitioning through GENERATING_REPORT -> REPORT_READY
        # so observers never see a terminal workflow whose report isn't finalized yet.
        row.status = "RUNNING"
        row.outcome = outcome
        if error_code:
            row.error_code = error_code
        if error_message:
            row.error_message = error_message
        if recovery_required is not None:
            row.recovery_required = recovery_required
        row.updated_at = utcnow()
        lab_controller.bump_context_revision(db, env_id)
    if recovery_required:
        ws.mark_recovery(status.lower(), error_message or status, env_id, workflow_id=workflow_id, run_id=rec_run_id)

    # Transition cleanly through GENERATING_REPORT -> REPORT_READY while PRESERVING terminal failure/cancel status!
    _generate_and_freeze_report(rt, env_id, workflow_id, preserve_status=status, preserve_outcome=outcome)


def _generate_and_freeze_report(
    rt,
    env_id: str,
    workflow_id: str,
    *,
    preserve_status: str,
    preserve_outcome: str,
    security_status: str | None = None,
    availability_status: str | None = None,
) -> None:
    try:
        with session_scope() as db:
            wf = db.get(ScenarioWorkflowRow, workflow_id)
            if wf is not None:
                if security_status is not None:
                    wf.security_status = security_status
                if availability_status is not None:
                    wf.availability_status = availability_status
                if wf.stage != "GENERATING_REPORT" and wf.stage != "REPORT_READY":
                    validate_stage_transition(wf.stage, "GENERATING_REPORT")
                    stages = json.loads(wf.stage_states_json or "{}")
                    now_iso = utcnow().isoformat()
                    previous = stages.get(wf.stage)
                    if previous and previous.get("status") in ("PENDING", "RUNNING"):
                        previous["status"] = "COMPLETED"
                        previous["finished_at"] = now_iso
                        if previous.get("started_at"):
                            previous["duration_ms"] = max(0, round((as_utc(inc.parse_time(now_iso)) - as_utc(inc.parse_time(previous["started_at"]))).total_seconds() * 1000))
                    stages.setdefault("GENERATING_REPORT", {})["status"] = "RUNNING"
                    stages["GENERATING_REPORT"]["started_at"] = now_iso
                    wf.stage = "GENERATING_REPORT"
                    wf.stage_states_json = json.dumps(stages)
                wf.updated_at = utcnow()
                lab_controller.bump_context_revision(db, env_id)
        report_service.generate_workflow_report(
            rt, workflow_id, terminal_status=preserve_status, terminal_outcome=preserve_outcome,
        )
        _transition_stage(
            env_id,
            workflow_id,
            "REPORT_READY",
            stage_status="COMPLETED",
            finish_prev_status="COMPLETED",
            wf_status=preserve_status,
            outcome=preserve_outcome,
            report_status="READY",
            **({"security_status": security_status} if security_status else {}),
            **({"availability_status": availability_status} if availability_status else {}),
        )
    except Exception as exc:  # noqa: BLE001 - report failure must NEVER hide real security outcome
        report_service.record_report_failure(workflow_id, f"{type(exc).__name__}: {exc}")
        _update_workflow_fields(env_id, workflow_id, status=preserve_status, outcome=preserve_outcome, report_status="FAILED")


def _select_containment_strategy(simulation: dict) -> dict | None:
    results = simulation.get("strategy_results") or []
    rec_id = (simulation.get("recommendation") or {}).get("strategy_id")
    if rec_id:
        chosen = next((r for r in results if r["strategy_id"] == rec_id and r.get("execution_eligibility", {}).get("eligible")), None)
        if chosen and chosen.get("complete_containment"):
            return chosen
    # Never auto-select simulation-only, unsafe, unknown, or lower-scoring incomplete over eligible complete strategy!
    complete = [
        r for r in results
        if r.get("execution_eligibility", {}).get("eligible")
        and r.get("complete_containment") is True
        and not r.get("simulation_only")
        and not r.get("safety_warnings_unsafe")
        and not r.get("unknown_outcomes")
        and r.get("score") is not None
    ]
    if complete:
        complete.sort(key=lambda r: (r["score"], r["strategy_id"]))
        return complete[0]
    return None


def _strategy_ops_and_meta(db, workflow_id: str, run_id: str, simulation_id: str, strategy_id: str) -> tuple[dict, list[ChangeOp], str]:
    sim_rows = db.scalars(
        select(SimulationRow).where(SimulationRow.run_id == run_id, SimulationRow.scenario_id.is_not(None))
    ).all()
    raw = next((json.loads(s.result_json) for s in sim_rows if json.loads(s.result_json).get("strategy_id") == strategy_id), None)
    if raw is None:
        raise conflict("strategy_not_found", f"Strategy {strategy_id} not found in simulation {simulation_id}.")
    ops = [ChangeOp.model_validate(o) for o in raw.get("ops") or []]
    return raw, ops, containment_scope.operation_digest(ops)


def _perform_stages(
    rt,
    scenario_id: str,
    workflow_id: str,
    fencing_token: int,
    operator_ctx: auth_service.OperatorContext | None,
    *,
    resume_from_stage: str | None = None,
) -> bool:
    """Execute the transition-graph workflow. Returns True iff paused cleanly holding reservation."""
    env_id = rt.settings.environment_id
    sc = ws._scenario(rt, scenario_id)
    fixture = rt.settings.is_fixture

    def check_alive():
        lab_controller.assert_reservation_active(env_id, workflow_id, fencing_token)

    def restore_frozen_plan(current_env):
        with session_scope() as db:
            saved = json.loads(db.get(ScenarioWorkflowRow, workflow_id).details_json or "{}").get("activation_plan")
        if fixture:
            return ws.stage_prepare_plan(rt, scenario_id, current_env)
        if not saved or saved.get("scenario_id") != scenario_id:
            raise conflict("activation_plan_missing", "The approved activation plan is unavailable; reset and preview again.")
        restore = [ChangeOp.model_validate(o) for o in saved["restore"]]
        setup = [ChangeOp.model_validate(o) for o in saved["setup"]]
        if containment_scope.operation_digest(restore + setup) != saved.get("activation_digest"):
            raise conflict("activation_plan_invalid", "The stored activation plan does not match its approved digest.")
        loaded = ws.stage_prepare_plan(rt, scenario_id, current_env, cutoff=datetime.fromisoformat(saved["cutoff"]))
        loaded.update({"restore": restore, "setup": setup, "previous_run": saved.get("previous_run"), "digest": saved["activation_digest"]})
        return loaded

    with session_scope() as db:
        wf_snapshot = db.get(ScenarioWorkflowRow, workflow_id)
        if wf_snapshot is None:
            raise not_found("workflow")
        run_id = wf_snapshot.run_id
        current_stage = resume_from_stage or wf_snapshot.stage

    # Helper to jump cleanly when resuming
    past = lambda target: resume_from_stage is not None and _stage_index(resume_from_stage) > _stage_index(target)

    # 1. VALIDATING_ENVIRONMENT
    plan = None
    env = None
    if not past("VALIDATING_ENVIRONMENT"):
        check_alive()
        _update_workflow_fields(env_id, workflow_id, status="RUNNING")
        # Scenario 2 needs unblocked session state before creating a fresh stale elevated session;
        # wait only if an unprotected active elevated session exists without session_controls.
        env = rt.environment(fresh=True)
        if scenario_id == "risky_privileged_session":
            from .lab_reset import known_sessions
            rep = env.identity("reports")
            deadline = time.monotonic() + rt.settings.authorization_wait_timeout_seconds
            while True:
                check_alive()
                sessions = [
                    s for s in known_sessions(environment_id=env_id)
                    if s.identity_id == "reports" and (s.target_role == "analytics" or (s.claims_snapshot or {}).get("elevated_role"))
                    and not (rep and (rep.disabled or rep.block_elevated_claims or rep.session_min_auth_time > s.auth_time))
                ]
                if not sessions:
                    break
                if any(s.expires_at is None for s in sessions) or time.monotonic() >= deadline:
                    _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                       error_code="temporary_credential_active",
                                       error_message="An unprotected elevated Firebase session is still active; enforce session_controls or reset.",
                                       stage_status="BLOCKED", recovery_required=False)
                    return False
                if _shutdown_requested:
                    return True
                _wake_event(workflow_id).wait(0.5)
                _wake_event(workflow_id).clear()
        env_rev = environment_revision(env)
        if not fixture:
            op_res = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "FAIL", "detail": "no validate_operator"}
            if rt.settings.dry_run:
                _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                   error_code="dry_run_blocked", error_message="AEGIS_DRY_RUN=true blocks live mutations.", stage_status="BLOCKED")
                return False
            if op_res.get("status") != "PASS":
                _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                   error_code="operator_identity_invalid", error_message=op_res.get("detail") or "Operator identity invalid.", stage_status="BLOCKED")
                return False
            pre = scenario_service.live_preconditions(rt, sc)
            failed = [c for c in pre if c.get("status") != "PASS"]
            if failed:
                _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                   error_code="preconditions_failed", error_message="; ".join(c["detail"] for c in failed), stage_status="BLOCKED")
                return False
            if env.guardrail_visibility not in ("complete", "standalone_no_org") or env.authorization_uncertainty():
                _finalize_terminal(
                    rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                    error_code="authorization_guardrails_unknown",
                    error_message="Live GCP execution blocked: IAM/hierarchy guardrails cannot be completely read.",
                    stage_status="BLOCKED",
                )
                return False
        _update_workflow_fields(env_id, workflow_id, environment_revision=env_rev)
        if fixture:
            plan = ws.stage_prepare_plan(rt, scenario_id, env)

    # 2-3. Activation authorization gate
    activation_auth_id = None
    activation_digest = None
    if not past("VALIDATING_ACTIVATION_AUTHORIZATION"):
        check_alive()
        if fixture:
            _transition_stage(
                env_id, workflow_id, "VALIDATING_ACTIVATION_AUTHORIZATION",
                skipped_stages=("WAITING_FOR_ACTIVATION_AUTHORIZATION",), wf_status="RUNNING",
                activation_authorization={"mode": "fixture", "detail": "Fixture mode changes no GCP resources; no authorization required."},
            )
            _transition_stage(env_id, workflow_id, "RESTORING_BASELINE", wf_status="RUNNING")
        else:
            from .lab_reset import session_revision
            while True:
                check_alive()
                with session_scope() as db:
                    cur = db.get(ScenarioWorkflowRow, workflow_id)
                    stage_now, status_now = cur.stage, cur.status
                # No plan is consumed while waiting. Always rediscover after
                # approval, immediately before validating the frozen plan.
                if stage_now == "WAITING_FOR_ACTIVATION_AUTHORIZATION":
                    if status_now == "WAITING_FOR_AUTHORIZATION" and not _wait_for_authorization(rt, env_id, workflow_id, fencing_token):
                        return True
                    check_alive()
                    _transition_stage(env_id, workflow_id, "VALIDATING_ACTIVATION_AUTHORIZATION", wf_status="RUNNING",
                                      authorization_deadline_at=None, pending_authorization=None)
                    continue
                if stage_now != "VALIDATING_ENVIRONMENT" or env is None:
                    env = rt.environment(fresh=True)
                with session_scope() as db:
                    saved_plan = json.loads(db.get(ScenarioWorkflowRow, workflow_id).details_json or "{}").get("activation_plan")
                cutoff = datetime.fromisoformat(saved_plan["cutoff"]) if saved_plan and saved_plan.get("cutoff") else None
                plan = ws.stage_prepare_plan(rt, scenario_id, env, cutoff=cutoff)
                sess_rev = session_revision(plan["sessions"])
                act_digest = containment_scope.operation_digest(plan["restore"] + plan["setup"])
                env_rev = environment_revision(env)
                if saved_plan and (saved_plan.get("environment_revision") != env_rev or saved_plan.get("session_revision") != sess_rev or saved_plan.get("activation_digest") != act_digest):
                    plan = ws.stage_prepare_plan(rt, scenario_id, env)
                    sess_rev = session_revision(plan["sessions"])
                    act_digest = containment_scope.operation_digest(plan["restore"] + plan["setup"])
                    saved_plan = None
                if not saved_plan:
                    saved_plan = {"scenario_id": scenario_id, "environment_revision": env_rev, "session_revision": sess_rev,
                                  "previous_run": plan["previous_run"], "activation_digest": act_digest,
                                  "restore": [o.model_dump(mode="json") for o in plan["restore"]],
                                  "setup": [o.model_dump(mode="json") for o in plan["setup"]], "cutoff": plan["cutoff"].isoformat()}
                    _update_workflow_fields(env_id, workflow_id, activation_plan=saved_plan)
                pending = {"purpose": "scenario_activation", "activation_digest": act_digest,
                           "environment_revision": env_rev, "session_revision": sess_rev,
                           "baseline_restoration": [describe_op(o, env) for o in plan["restore"]],
                           "scenario_setup": [describe_op(o, env) for o in plan["setup"]]}
                if stage_now == "VALIDATING_ENVIRONMENT":
                    if lab_controller.has_active_authorization(env_id, workflow_id, "scenario_activation"):
                        _transition_stage(env_id, workflow_id, "VALIDATING_ACTIVATION_AUTHORIZATION",
                                          skipped_stages=("WAITING_FOR_ACTIVATION_AUTHORIZATION",), wf_status="RUNNING")
                        continue
                    deadline = utcnow() + timedelta(seconds=rt.settings.authorization_wait_timeout_seconds)
                    _transition_stage(env_id, workflow_id, "WAITING_FOR_ACTIVATION_AUTHORIZATION",
                                      stage_status="RUNNING", wf_status="WAITING_FOR_AUTHORIZATION",
                                      authorization_deadline_at=deadline, pending_authorization=pending)
                    continue
                try:
                    auth = lab_controller.validate_boundary_authorization(
                        rt, purpose="scenario_activation", workflow_id=workflow_id, run_id=None,
                        expected_env_revision=env_rev, expected_session_revision=sess_rev,
                        expected_op_digest=act_digest, operator_ctx=operator_ctx,
                    )
                except ServiceError as auth_err:
                    if auth_err.code in REAUTHORIZABLE_ERRORS:
                        deadline = utcnow() + timedelta(seconds=rt.settings.authorization_wait_timeout_seconds)
                        _transition_stage(
                            env_id, workflow_id, "WAITING_FOR_ACTIVATION_AUTHORIZATION",
                            stage_status="RUNNING", wf_status="WAITING_FOR_AUTHORIZATION",
                            finish_prev_status="FAILED", finish_prev_error=auth_err.message,
                            authorization_deadline_at=deadline,
                            pending_authorization={**pending, "reason": auth_err.message, "error_code": auth_err.code},
                        )
                        continue
                    _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                       error_code=auth_err.code, error_message=auth_err.message, stage_status="BLOCKED")
                    return False
                activation_auth_id = auth.id if auth is not None else None
                activation_digest = act_digest
                _transition_stage(env_id, workflow_id, "RESTORING_BASELINE", wf_status="RUNNING",
                                  activation_authorization_id=activation_auth_id, activation_digest=act_digest)
                break

    # 3. RESTORING_BASELINE
    restored = []
    if not past("RESTORING_BASELINE"):
        check_alive()
        if env is None:
            env = rt.environment(fresh=True)
        if plan is None:
            plan = restore_frozen_plan(env)
        with lab_controller.short_mutation_lock(rt, "workflow", workflow_id, "restoring_baseline", fencing_token=fencing_token):
            restored = ws.stage_restore_baseline(
                rt, env, plan["restore"],
                operator_ctx.operator_name if operator_ctx else "fixture-operator",
                owner_kind="workflow", owner_id=workflow_id, fencing_token=fencing_token,
                automatic=f"baseline restoration before activating {scenario_id}",
            )
            if plan["restore"] and not results_match_operations(plan["restore"], restored):
                ws.mark_recovery("activation", "baseline restoration failed", env_id, workflow_id=workflow_id)
                _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                                   error_code="baseline_restoration_failed", error_message="Baseline restoration incomplete.",
                                   recovery_required=True)
                return False
        _transition_stage(env_id, workflow_id, "VERIFYING_BASELINE", wf_status="RUNNING")

    # 4. VERIFYING_BASELINE
    check = {"configuration_restored": True, "known_sessions_contained": True, "legitimate_services_verified": True, "baseline_verified": True}
    if not past("VERIFYING_BASELINE"):
        check_alive()
        if plan is None:
            plan = restore_frozen_plan(env)
        try:
            env, check = ws.stage_verify_baseline(rt, env, plan["sessions"])
        except Exception as exc:  # noqa: BLE001
            ws.mark_recovery("activation", f"post-restoration verification failed: {exc}", env_id, workflow_id=workflow_id)
            _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                               error_code="baseline_unverifiable", error_message=str(exc), recovery_required=True)
            return False
        if not check["baseline_verified"]:
            ws.mark_recovery("activation", "baseline could not be verified", env_id, workflow_id=workflow_id)
            _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                               error_code="baseline_required", error_message="; ".join(check.get("warnings") or ["Baseline check failed."]),
                               recovery_required=True)
            return False
        _transition_stage(env_id, workflow_id, "ARCHIVING_PREVIOUS_RUN", wf_status="RUNNING", environment_revision=environment_revision(env))

    # 5. ARCHIVING_PREVIOUS_RUN
    if not past("ARCHIVING_PREVIOUS_RUN"):
        check_alive()
        if env is None:
            env = rt.environment()
        if plan is None:
            plan = restore_frozen_plan(env)
        ws.stage_archive_previous_run(rt, plan["previous_run"], env, scenario_id)
        _transition_stage(env_id, workflow_id, "ACTIVATING_SCENARIO", wf_status="RUNNING")

    # 6. ACTIVATING_SCENARIO
    if not past("ACTIVATING_SCENARIO"):
        check_alive()
        if env is None:
            env = rt.environment(fresh=True)
        if plan is None:
            plan = restore_frozen_plan(env)
        req_run = ScenarioRunRequest(approved_by=(operator_ctx.operator_name if operator_ctx else "fixture-operator"), acknowledge=True)
        if not fixture:
            # Revalidate the (already consumed) activation authorization before this SECOND external mutation:
            # operator session, GCP principal, TTL, workflow binding and the authorized setup digest.
            if activation_auth_id is None:
                with session_scope() as db:
                    det = json.loads(db.get(ScenarioWorkflowRow, workflow_id).details_json or "{}")
                activation_auth_id = det.get("activation_authorization_id")
                activation_digest = det.get("activation_digest")
            try:
                lab_controller.revalidate_consumed_authorization(
                    rt, auth_id=activation_auth_id, workflow_id=workflow_id, purpose="scenario_activation",
                    operator_ctx=operator_ctx, expected_digest=activation_digest,
                )
            except ServiceError as auth_err:
                # The lab is at a verified baseline here (restoration + verification succeeded): block cleanly,
                # no scenario change is made and no recovery is required.
                _finalize_terminal(rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                                   error_code=auth_err.code, error_message=auth_err.message, stage_status="BLOCKED",
                                   recovery_required=False)
                return False
        with lab_controller.short_mutation_lock(rt, "workflow", workflow_id, "activating_scenario", fencing_token=fencing_token):
            act_out = ws.stage_activate_scenario(
                rt, scenario_id, req_run, env=env, plan=plan, check=check, restored=restored,
                prev_id=plan["previous_run"], workflow_id=workflow_id, owner_id=workflow_id, fencing_token=fencing_token,
            )
        run_id = act_out["run_id"]
        if act_out["run"]["status"] == "FAILED":
            _finalize_terminal(
                rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                error_code="scenario_activation_failed",
                error_message=(act_out["run"].get("recovery") or {}).get("reason") or "Scenario activation failed.",
                recovery_required=True,
            )
            return False
        _transition_stage(env_id, workflow_id, "CAPTURING_ATTACK_STATE", wf_status="RUNNING", run_id=run_id)

    # 7. CAPTURING_ATTACK_STATE
    if not past("CAPTURING_ATTACK_STATE"):
        check_alive()
        try:
            ws.stage_capture_attack_state(rt, scenario_id, run_id)
        except Exception as exc:  # noqa: BLE001
            log.warning("attack state snapshot failed for %s: %s", run_id, exc)
        _transition_stage(env_id, workflow_id, "WAITING_FOR_EVIDENCE", wf_status="WAITING_FOR_EVIDENCE")

    # 8. WAITING_FOR_EVIDENCE (never holds rt.lock or LabMutationLockRow!)
    if not past("WAITING_FOR_EVIDENCE"):
        check_alive()
        # Live checks drain telemetry and reconcile immediately on the first poll.
        if fixture:
            ws.reconcile_run_evidence(rt, scenario_id, run_id)
            with session_scope() as db:
                rrow = ws._explicit_run(db, scenario_id, run_id, env_id)
                if not rrow or rrow.incident_id is None:
                    _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                                       error_code="no_evidence", error_message="No fixture detection was attributed to run.")
                    return False
        else:
            def _check_with_reconcile(sc_id: str, r_id: str) -> dict:
                if rt.consumer is not None:
                    try:
                        rt.consumer.poll_once()
                    except Exception:  # noqa: BLE001
                        pass
                ws.reconcile_run_evidence(rt, sc_id, r_id)
                return live_evidence_gate.readiness(sc_id, r_id)

            def _progress_cb(res):
                _update_workflow_fields(env_id, workflow_id, evidence_progress=res)

            def _auth_valid_cb():
                try:
                    lab_controller.assert_reservation_active(env_id, workflow_id, fencing_token)
                    return True
                except ServiceError:
                    return False

            def _wait_or_stop(seconds: float) -> bool:
                ev = lab_controller.cancel_event_for(workflow_id)
                wake = _wake_event(workflow_id)
                deadline = time.monotonic() + max(0.0, float(seconds))
                while not ev.is_set() and not _shutdown_requested:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    if wake.wait(timeout=min(rem, 0.2)):
                        wake.clear()
                        if _shutdown_requested or ev.is_set():
                            return True
                return True

            wait_out = live_evidence_wait.wait_for_evidence(
                scenario_id, run_id,
                timeout_seconds=rt.settings.live_evidence_timeout_seconds,
                poll_seconds=rt.settings.live_evidence_poll_seconds,
                cancelled=lab_controller.cancel_event_for(workflow_id),
                on_progress=_progress_cb,
                authorization_check=_auth_valid_cb,
                _check=_check_with_reconcile,
                _wait=_wait_or_stop,
            )
            ws.reconcile_run_evidence(rt, scenario_id, run_id)
            if _shutdown_requested:
                return True
            st = wait_out["status"]
            if st == "CANCELLED":
                raise ServiceError(409, "workflow_cancelled", "Cancelled while waiting for Firebase telemetry.")
            if st == "TIMED_OUT":
                last_chk = wait_out.get("last_check") or {}
                _finalize_terminal(
                    rt, env_id, workflow_id, status="TIMED_OUT", outcome="TIMED_OUT",
                    error_code="evidence_timeout",
                    error_message=f"Firebase instrumentation / local Document Service evidence wait timed out ({last_chk.get('reason')}: matched {last_chk.get('matched_count', 0)}/{last_chk.get('expected_count', '?')}).",
                    evidence_progress=last_chk, recovery_required=True,
                )
                return False
            if st != "READY":
                _finalize_terminal(
                    rt, env_id, workflow_id, status="BLOCKED" if st == "BLOCKED" else "FAILED",
                    outcome="BLOCKED" if st == "BLOCKED" else "FAILED",
                    error_code=wait_out.get("reason") or "evidence_incomplete",
                    error_message=f"Evidence gate stopped with status {st} ({wait_out.get('reason')}).",
                    evidence_progress=wait_out.get("last_check") or {}, recovery_required=True,
                )
                return False
        _transition_stage(env_id, workflow_id, "DETECTING_THREATS", wf_status="RUNNING")

    # 9. DETECTING_THREATS
    if not past("DETECTING_THREATS"):
        check_alive()
        with session_scope() as db:
            rrow = ws._require_active(db, scenario_id, run_id, env_id)
            ws.attribute(db, rrow, sc)
            if rrow.incident_id is None:
                _finalize_terminal(rt, env_id, workflow_id, status="FAILED", outcome="FAILED",
                                   error_code="no_detection", error_message="No supported threat detection found for run.")
                return False
            incident = db.get(IncidentRow, rrow.incident_id)
            if rrow.status == "DETECTED":
                ws.refresh_attack_snapshot(rt, db, rrow, sc)
            ev_rev = ws.evidence_revision(incident)
            tc_rev = ws.threat_context_revision(incident)
            sess_rev = ws._digest(ws.session_context(incident))
        _transition_stage(
            env_id, workflow_id, "ANALYZING_ATTACK_PATHS", wf_status="RUNNING",
            evidence_revision=ev_rev, threat_context_revision=tc_rev, session_context_revision=sess_rev,
        )

    # 10. ANALYZING_ATTACK_PATHS
    if not past("ANALYZING_ATTACK_PATHS"):
        check_alive()
        ws.analyze(rt, scenario_id, run_id)
        _transition_stage(env_id, workflow_id, "SIMULATING_STRATEGIES", wf_status="RUNNING")

    # 11–13 Simulation & Strategy Selection & Containment Authorization Validation loop (handles drift recalculation!)
    simulation = None
    selected = None
    while True:
        check_alive()
        with session_scope() as db:
            cur_wf = db.get(ScenarioWorkflowRow, workflow_id)
            st_now = cur_wf.stage
        if st_now == "VALIDATING_CONTAINMENT_AUTHORIZATION" and simulation is None and run_id:
            simulation = ws.strategies(rt, scenario_id, run_id)
            selected = _select_containment_strategy(simulation)
            if selected is None:
                _finalize_terminal(
                    rt, env_id, workflow_id, status="COMPLETED", outcome="NO_ELIGIBLE_STRATEGY",
                    error_code="no_eligible_strategy",
                    error_message="No eligible complete containment strategy passed safety & uncertainty gates.",
                    stage_status="COMPLETED", recovery_required=True,
                )
                return False
        if st_now == "SIMULATING_STRATEGIES":
            simulation = ws.simulate(rt, scenario_id, run_id)
            ctx = simulation.get("context") or {}
            _transition_stage(
                env_id, workflow_id, "SELECTING_STRATEGY", wf_status="RUNNING",
                simulation_id=simulation["simulation_id"],
                environment_revision=simulation["environment_revision"],
                evidence_revision=ctx.get("evidence_revision"),
                threat_context_revision=ctx.get("threat_context_revision"),
                dependency_revision=ctx.get("dependency_revision"),
            )

        check_alive()
        with session_scope() as db:
            cur_wf = db.get(ScenarioWorkflowRow, workflow_id)
            st_now = cur_wf.stage
        if st_now == "SELECTING_STRATEGY":
            if simulation is None:
                simulation = ws.strategies(rt, scenario_id, run_id)
            selected = _select_containment_strategy(simulation)
            if selected is None:
                _finalize_terminal(
                    rt, env_id, workflow_id, status="COMPLETED", outcome="NO_ELIGIBLE_STRATEGY",
                    error_code="no_eligible_strategy",
                    error_message="No eligible complete containment strategy passed safety & uncertainty gates.",
                    stage_status="COMPLETED", recovery_required=True,
                )
                return False
            _transition_stage(
                env_id, workflow_id, "VALIDATING_CONTAINMENT_AUTHORIZATION", wf_status="RUNNING",
                recommended_strategy_id=selected["strategy_id"],
            )

        check_alive()
        if fixture:
            _transition_stage(
                env_id, workflow_id, "EXECUTING_CONTAINMENT",
                skipped_stages=("WAITING_FOR_CONTAINMENT_AUTHORIZATION",),
                wf_status="RUNNING", executed_strategy_id=selected["strategy_id"],
            )
            break

        # Live GCP: revalidate freshness, guardrail completeness, evidence gate, and containment envelope
        env_now = rt.environment(fresh=True)
        with session_scope() as db:
            rrow = ws._require_active(db, scenario_id, run_id, env_id)
            validity = ws.evaluate_simulation_validity(rt, db, rrow, env_now)
            sim_id = rrow.simulation_id
            incident = db.get(IncidentRow, rrow.incident_id)
            ev_rev = ws.evidence_revision(incident)
            tc_rev = ws.threat_context_revision(incident)
            sess_rev = ws._digest(ws.session_context(incident))
            raw_strat, ops, op_digest = _strategy_ops_and_meta(db, workflow_id, run_id, sim_id, selected["strategy_id"])

        if validity.get("stale"):
            # Drift / new evidence invalidated simulation -> loop back cleanly to recalculate!
            _transition_stage(
                env_id, workflow_id, "SIMULATING_STRATEGIES", wf_status="RUNNING",
                finish_prev_status="COMPLETED",
                drift_recalculation=validity.get("stale_reasons"),
            )
            simulation = None
            continue

        gate = live_evidence_gate.readiness(scenario_id, run_id)
        if not gate.get("ready"):
            _finalize_terminal(
                rt, env_id, workflow_id, status="BLOCKED", outcome="BLOCKED",
                error_code=gate.get("reason") or "evidence_gate_failed",
                error_message="Live evidence readiness gate failed at containment boundary.", stage_status="BLOCKED", recovery_required=True,
            )
            return False

        op_check = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "PASS", "caller_principal": ""}
        op_principal = op_check.get("principal") or op_check.get("caller_principal") or ""
        sim_full = ws.strategies(rt, scenario_id, run_id)

        auth_ok, need_pause_reason = _assess_live_containment_auth(
            rt, env_id, workflow_id, run_id, scenario_id, sim_id, raw_strat, sim_full["recommendation"],
            ops, op_digest, op_principal, environment_revision(env_now), ev_rev, tc_rev, sess_rev, env_now,
        )
        if auth_ok:
        # Final strict boundary check (operator, GCP principal, digest, revisions, TTL, targets, op_types, max_disruption)
            try:
                lab_controller.validate_boundary_authorization(
                    rt, purpose="containment", workflow_id=workflow_id, run_id=run_id,
                    expected_env_revision=environment_revision(env_now),
                    expected_session_revision=sess_rev,
                    expected_op_digest=op_digest,
                    operator_ctx=operator_ctx,
                    simulation_id=sim_id,
                    strategy_id=selected["strategy_id"],
                    evidence_revision=ev_rev,
                    threat_context_revision=tc_rev,
                    expected_disruption=float(raw_strat.get("disruption") or 0.0),
                    target_ids=[o.target for o in ops],
                    op_types=[o.op for o in ops],
                )
                _transition_stage(
                    env_id, workflow_id, "EXECUTING_CONTAINMENT",
                    skipped_stages=("WAITING_FOR_CONTAINMENT_AUTHORIZATION",),
                    wf_status="RUNNING", executed_strategy_id=selected["strategy_id"],
                )
                break
            except ServiceError as b_err:
                need_pause_reason = b_err.message

        # Pause workflow cleanly at WAITING_FOR_CONTAINMENT_AUTHORIZATION with persisted deadline!
        deadline = utcnow() + timedelta(seconds=rt.settings.authorization_wait_timeout_seconds)
        _transition_stage(
            env_id, workflow_id, "WAITING_FOR_CONTAINMENT_AUTHORIZATION",
            stage_status="RUNNING", wf_status="WAITING_FOR_AUTHORIZATION",
            authorization_deadline_at=deadline,
            pending_authorization={
                "purpose": "containment",
                "reason": need_pause_reason,
                "scenario_id": scenario_id,
                "run_id": run_id,
                "simulation_id": sim_id,
                "strategy_id": selected["strategy_id"],
                "strategy_title": selected["title"],
                "disruption": selected.get("disruption"),
                "planned_changes": selected.get("planned_changes"),
                "operation_digest": op_digest,
                "environment_revision": environment_revision(env_now),
                "evidence_revision": ev_rev,
                "threat_context_revision": tc_rev,
                "session_revision": sess_rev,
                "deadline_at": deadline.isoformat(),
            },
        )
        if not _wait_for_authorization(rt, env_id, workflow_id, fencing_token):
            return True
        check_alive()
        _transition_stage(env_id, workflow_id, "VALIDATING_CONTAINMENT_AUTHORIZATION", wf_status="RUNNING",
                          authorization_deadline_at=None, pending_authorization=None)
        continue

    # 15. EXECUTING_CONTAINMENT
    check_alive()
    with lab_controller.short_mutation_lock(rt, "workflow", workflow_id, "executing_containment", fencing_token=fencing_token):
        exec_res = _execute_containment_ops(
            rt, env_id, workflow_id, scenario_id, run_id, fencing_token, selected["strategy_id"],
            operator_ctx.operator_name if operator_ctx else "fixture-operator",
        )
    if exec_res["status"] not in ("SUCCEEDED",):
        ws.mark_recovery("containment", f"Containment ended with status {exec_res['status']}", env_id, workflow_id=workflow_id, run_id=run_id)
    _transition_stage(env_id, workflow_id, "VERIFYING_OUTCOME", wf_status="RUNNING")

    # 16. VERIFYING_OUTCOME
    check_alive()
    ver = ws.verify(rt, scenario_id, run_id)
    sec = ver.get("security_status") or ver.get("security_objective") or "UNKNOWN"
    avail = ver.get("availability_status") or "UNKNOWN"
    if exec_res["status"] == "PARTIAL":
        final_outcome = "PARTIALLY_CONTAINED" if sec != "PASS" else "CONTAINED_WITH_DISRUPTION"
    elif exec_res["status"] != "SUCCEEDED":
        final_outcome = "CONTAINMENT_FAILED"
    elif sec == "PASS" and avail == "FAIL":
        final_outcome = "CONTAINED_WITH_DISRUPTION"
    elif sec == "PASS":
        final_outcome = "CONTAINED"
    elif sec == "FAIL":
        final_outcome = "PARTIALLY_CONTAINED" if ver.get("incident_status") == "PARTIALLY_CONTAINED" else "CONTAINMENT_FAILED"
    else:
        final_outcome = "VERIFICATION_UNKNOWN"

    # 17-18. GENERATING_REPORT -> REPORT_READY
    _generate_and_freeze_report(
        rt, env_id, workflow_id,
        preserve_status="COMPLETED", preserve_outcome=final_outcome,
        security_status=sec, availability_status=avail,
    )
    return False


def _stage_index(stage: str) -> int:
    from .workflow_models import WORKFLOW_STAGES
    return WORKFLOW_STAGES.index(stage) if stage in WORKFLOW_STAGES else 0


def _wait_for_authorization(rt, env_id: str, workflow_id: str, fencing_token: int) -> bool:
    """Wait without holding rt.lock or LabMutationLockRow until authorized, timed out, cancelled, or stopped."""
    wake = _wake_event(workflow_id)
    cancel_ev = lab_controller.cancel_event_for(workflow_id)
    while True:
        if _shutdown_requested:
            return False
        if cancel_ev.is_set():
            raise ServiceError(409, "workflow_cancelled", "Cancelled while awaiting authorization.")
        with session_scope() as db:
            wf = db.get(ScenarioWorkflowRow, workflow_id)
            if wf is None or wf.status in TERMINAL_WORKFLOW_STATUSES:
                return False
            if wf.cancel_requested:
                raise ServiceError(409, "workflow_cancelled", "Cancelled while awaiting authorization.")
            if wf.status != "WAITING_FOR_AUTHORIZATION":
                return True
            if wf.authorization_deadline_at is not None and utcnow() > as_utc(wf.authorization_deadline_at):
                raise ServiceError(408, "authorization_timed_out", "Timed out waiting for operator authorization.")
        if wake.wait(timeout=0.2):
            wake.clear()


def _assess_live_containment_auth(
    rt,
    env_id: str,
    workflow_id: str,
    run_id: str,
    scenario_id: str,
    simulation_id: str,
    raw_strategy: dict,
    recommendation: dict,
    ops: list[ChangeOp],
    op_digest: str,
    cloud_principal: str,
    env_rev: str,
    ev_rev: str | None,
    tc_rev: str | None,
    sess_rev: str,
    env,
) -> tuple[bool, str | None]:
    """Bind an active containment envelope (if permitted) and assess with containment_scope.assess."""
    with session_scope() as db:
        auth = db.scalars(
            select(WorkflowAuthorizationRow)
            .where(
                WorkflowAuthorizationRow.environment_id == env_id,
                WorkflowAuthorizationRow.workflow_id == workflow_id,
                WorkflowAuthorizationRow.purpose == "containment",
                WorkflowAuthorizationRow.status == "ACTIVE",
            )
            .order_by(WorkflowAuthorizationRow.created_at.desc())
        ).first()
        if auth is None:
            return False, "No active containment authorization exists for this workflow."
        if as_utc(auth.expires_at) <= utcnow():
            auth.status = "EXPIRED"
            return False, "Containment authorization expired."

        allowed_targets = frozenset(json.loads(auth.allowed_targets_json or "[]") or [o.target for o in ops])
        allowed_ops = frozenset(json.loads(auth.allowed_operation_types_json or "[]") or [o.op for o in ops])
        max_dis = auth.maximum_disruption if auth.maximum_disruption is not None else 0.0
        binding = containment_scope.ContainmentBinding(
            scenario_id=scenario_id,
            run_id=run_id,
            simulation_id=simulation_id,
            strategy_id=raw_strategy["strategy_id"],
            project_id=auth.project_id or auth.account_id,
            region=auth.region,
            cloud_principal=auth.cloud_principal or auth.aws_principal_arn or cloud_principal,
            environment_revision=env_rev,
            evidence_revision=ev_rev or "",
            threat_context_revision=tc_rev or "",
            operation_digest=op_digest,
            targets=allowed_targets,
            operation_types=allowed_ops,
            maximum_disruption=max_dis,
            expires_at=auth.expires_at,
        )
        assess_res = containment_scope.assess(
            binding,
            scenario_id=scenario_id,
            run_id=run_id,
            simulation_id=simulation_id,
            strategy=raw_strategy,
            recommendation=recommendation,
            cloud_principal=cloud_principal,
            evidence_revision=ev_rev or "",
            threat_context_revision=tc_rev or "",
            env=env,
            lab=rt.lab,
        )
        if not assess_res.get("within_scope"):
            return False, assess_res.get("reason") or "Containment candidate exceeds authorized envelope."

        # Reject stale explicit containment approvals if simulation/cloud state/evidence drifted
        if auth.bound_strategy_id and auth.bound_strategy_id != raw_strategy["strategy_id"]:
            return False, f"Selected strategy {raw_strategy['strategy_id']} differs from authorized {auth.bound_strategy_id}."
        if auth.bound_simulation_id and auth.bound_simulation_id != simulation_id:
            return False, "Simulation was recalculated after drift; re-authorization is required."
        if auth.bound_operation_digest and auth.bound_operation_digest != op_digest:
            return False, "Planned containment operations changed after drift; re-authorization is required."
        if auth.bound_simulation_id and auth.environment_revision and auth.environment_revision != env_rev:
            return False, "Cloud environment state changed after containment authorization; re-authorization is required."
        if auth.bound_evidence_revision and auth.bound_evidence_revision != (ev_rev or ""):
            return False, "Threat evidence changed after containment authorization; re-authorization is required."

        # Bind exact candidate fields onto a broader run-start envelope before validate_boundary_authorization runs
        auth.run_id = run_id
        auth.environment_revision = env_rev
        auth.session_revision = sess_rev
        auth.bound_simulation_id = simulation_id
        auth.bound_strategy_id = raw_strategy["strategy_id"]
        auth.bound_evidence_revision = ev_rev or ""
        auth.bound_threat_context_revision = tc_rev or ""
        auth.bound_operation_digest = op_digest
        return True, None


def _execute_containment_ops(
    rt,
    env_id: str,
    workflow_id: str,
    scenario_id: str,
    run_id: str,
    fencing_token: int,
    strategy_id: str,
    approved_by: str,
) -> dict:
    """Record ActionRow audit trail, capture pre-change snapshot, execute each op with OperationIntent journaling."""
    from .containment_scope import operation_digest

    with session_scope() as db:
        row = ws._require_active(db, scenario_id, run_id, env_id)
        incident = db.get(IncidentRow, row.incident_id)
        if not row.simulation_id or incident is None:
            raise conflict("no_simulation", "Missing active simulation/incident before containment execution.")
        sim_meta = json.loads(incident.analysis_json).get("simulation") or {}
        sims = [db.get(SimulationRow, i) for i in sim_meta.get("row_ids", [])]
        sim_row = next((s for s in sims if s and json.loads(s.result_json)["strategy_id"] == strategy_id), None)
        if sim_row is None:
            raise not_found(f"strategy {strategy_id}")
        sim_result = json.loads(sim_row.result_json)
        ops = [ChangeOp.model_validate(o) for o in sim_result.get("ops") or []]
        iid = incident.id
        sim_db_id = sim_row.id

    env = rt.environment(fresh=True)
    checks = []
    if not rt.settings.is_fixture:
        checks.append(validate_project(rt.adapter))
    checks += validate_ops(ops, env, rt.lab, "remediation")
    cur_rev = environment_revision(env)
    token = new_token()

    with session_scope() as db:
        inc._supersede_pending(db, iid)
        action = ActionRow(
            environment_id=env_id,
            scenario_id=scenario_id,
            run_id=run_id,
            incident_id=iid,
            simulation_id=sim_db_id,
            approval_status="APPROVED",
            execution_status="RUNNING",
            planned_changes_json=json.dumps(
                {
                    "strategy_id": strategy_id,
                    "title": sim_result["title"],
                    "ops": sim_result["ops"],
                    "described": sim_result["planned_changes"],
                    "targets": sim_result.get("targets") or sim_result.get("affected_identities") or [],
                },
                default=str,
            ),
            approval_token=token,
            approved_by=approved_by,
            environment_revision=cur_rev,
            approval_expires_at=approval_expiry(rt.settings.approval_ttl_seconds),
        )
        db.add(action)
        db.flush()
        action_id = action.id
        snap_ref = inc.write_snapshot(
            rt, iid, action_id=action_id, kind="remediation",
            snapshot=inc.snapshot_targets(env, ops), revision=cur_rev,
        )
        action.snapshot_reference = snap_ref
        row = ws._require_active(db, scenario_id, run_id, env_id)
        incident_obj = db.get(IncidentRow, iid)
        if incident_obj is not None and incident_obj.status in ("SIMULATED", "ANALYZED", "DETECTED"):
            inc.transition(incident_obj, "APPROVED")
        d = ws._details(row)
        d["approval"] = {
            "action_id": action_id,
            "strategy_id": strategy_id,
            "simulation_id": sim_row.id,
            "approved_by": approved_by,
            "valid": True,
            "approved_at": utcnow().isoformat(),
            "op_digest": operation_digest(ops),
            "environment_revision": cur_rev,
        }
        ws._set_details(row, d)
        if row.status in ("SIMULATED", "ANALYZED", "DETECTED"):
            ws._move(row, "APPROVED")
        if "REMEDIATING" in ws.TRANSITIONS.get(row.status, set()):
            ws._move(row, "REMEDIATING")

    # Apply each change under write-ahead OperationIntentRow journaling!
    results = []
    uncertain_error = None
    op_digest = operation_digest(ops)
    for idx, op in enumerate(ops):
        intent_id = lab_controller.begin_operation_intent(
            env_id, "workflow", workflow_id, run_id, fencing_token,
            op_digest, idx, op.model_dump(mode="json"),
        )
        try:
            step_res = rt.adapter.apply_changes([op], dry_run=False)
            item = step_res[0] if step_res else {"op": op.op, "target": op.target, "status": "failed"}
            lab_controller.finish_operation_intent(
                intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item
            )
            results.append(item)
            if item.get("status") != "applied":
                break
        except Exception as exc:  # noqa: BLE001
            lab_controller.finish_operation_intent(intent_id, "UNCERTAIN", {"error": str(exc)[:300]})
            # Persist the failed action and invalidate its approval before the workflow
            # freezes its report. Never retry or advance to verification on uncertainty.
            uncertain_error = exc
            results.append({"op": op.op, "target": op.target, "status": "uncertain", "intent_id": intent_id})
            break

    if ops and results_match_operations(ops, results):
        exec_status = "SUCCEEDED"
    elif any(isinstance(r, dict) and r.get("status") == "applied" for r in results):
        exec_status = "PARTIAL"
    else:
        exec_status = "FAILED"

    exec_payload = {
        "action_id": action_id,
        "status": exec_status,
        "mode": rt.settings.mode,
        "snapshot_reference": snap_ref,
        "completed_changes": [r for r in results if isinstance(r, dict) and r.get("status") == "applied"],
        "results": results,
    }
    with session_scope() as db:
        action = db.get(ActionRow, action_id)
        action.execution_status = exec_status
        action.execution_result_json = json.dumps(exec_payload, default=str)
        incident = db.get(IncidentRow, iid)
        if exec_status == "SUCCEEDED" and incident.status != "EXECUTED":
            inc.transition(incident, "EXECUTED")
        elif exec_status != "SUCCEEDED":
            inc.transition(incident, "FAILED")
        inc.record_operation(
            db, "remediation", f"workflow-{workflow_id}",
            {"results": results, "match": inc.ops_match_entries(ops), "window_start": (inc.audit_window_start() - timedelta(minutes=1)).isoformat(),
             "window_end": (utcnow() + timedelta(minutes=30)).isoformat()},
            approved_by=approved_by, environment_id=env_id,
        )
        row = ws._require_active(db, scenario_id, run_id, env_id)
        incident_obj = db.get(IncidentRow, iid)
        if incident_obj is not None and incident_obj.status in ("SIMULATED", "ANALYZED", "DETECTED"):
            inc.transition(incident_obj, "APPROVED")
        d = ws._details(row)
        d["execution"] = exec_payload
        d["approval"]["valid"] = False
        ws._set_details(row, d)
        ws._move(row, "REMEDIATED" if exec_status == "SUCCEEDED" else "FAILED")
    if uncertain_error is not None:
        ws.mark_recovery("containment", "An external containment operation has an unknown outcome. Lab Reset is required.",
                         env_id, workflow_id=workflow_id, run_id=run_id)
        _update_workflow_fields(env_id, workflow_id, recovery_required=True)
        raise uncertain_error
    rt.environment(fresh=True)
    return exec_payload


def authorize(
    rt,
    workflow_id: str,
    *,
    purpose: str,
    approved_by: str,
    acknowledge: bool,
    operator_ctx: auth_service.OperatorContext | None = None,
    simulation_id: str | None = None,
    strategy_id: str | None = None,
    max_disruption: float | None = None,
    allowed_targets: list[str] | None = None,
    allowed_operation_types: list[str] | None = None,
) -> dict:
    """Persist server-side scoped authorization and wake workflow into VALIDATING_*_AUTHORIZATION."""
    if not acknowledge:
        raise bad_request("acknowledgement_required", "Explicit acknowledgement is required.")
    env_id = rt.settings.environment_id
    if not rt.settings.is_fixture:
        if operator_ctx is None or not operator_ctx.authenticated:
            raise ServiceError(401, "operator_session_required", "Authenticated operator session is required.")
        op_check = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "PASS", "principal": ""}
        if op_check.get("status") != "PASS":
            raise ServiceError(403, "firebase_operator_invalid", op_check.get("detail") or "Firebase operator validation failed.")
        gcp_principal = op_check.get("principal") or op_check.get("caller_principal") or ""
    else:
        gcp_principal = "fixture:local"

    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None or wf.environment_id != env_id:
            raise not_found("workflow")
        if wf.status != "WAITING_FOR_AUTHORIZATION":
            raise conflict("not_awaiting_authorization", f"Workflow is in status {wf.status}, not awaiting authorization.")
        det = json.loads(wf.details_json or "{}")
        pending = det.get("pending_authorization") or {}
        now = utcnow()
        exp = now + timedelta(seconds=rt.settings.approval_ttl_seconds)

        # Resolve latest revisions from pending authorization / DB
        if wf.stage == "WAITING_FOR_ACTIVATION_AUTHORIZATION":
            auth_purpose = "scenario_activation"
            env_rev = pending.get("environment_revision") or (wf.environment_revision or "")
            sess_rev = pending.get("session_revision") or ""
            act_digest = pending.get("activation_digest") or ""
            bound_sim, bound_strat, bound_ev, bound_tc, bound_dig = None, None, None, None, None
        else:
            auth_purpose = "containment"
            env_rev = pending.get("environment_revision") or (wf.environment_revision or "")
            sess_rev = pending.get("session_revision") or (wf.session_context_revision or "")
            act_digest = ""
            bound_sim = simulation_id or pending.get("simulation_id") or wf.simulation_id
            bound_strat = strategy_id or pending.get("strategy_id") or wf.recommended_strategy_id
            bound_ev = pending.get("evidence_revision") or (wf.evidence_revision or "")
            bound_tc = pending.get("threat_context_revision") or (wf.threat_context_revision or "")
            bound_dig = pending.get("operation_digest") or ""

        db.add(
            WorkflowAuthorizationRow(
                id=f"auth-{secrets.token_hex(10)}",
                environment_id=env_id,
                workflow_id=wf.id,
                run_id=wf.run_id,
                purpose=auth_purpose,
                project_id=rt.lab.project_id,
                account_id=rt.lab.project_id,
                region=rt.lab.region,
                operator_session_id=operator_ctx.session_id if operator_ctx else None,
                operator_name=operator_ctx.operator_name if operator_ctx else approved_by,
                cloud_principal=gcp_principal,
                aws_principal_arn=gcp_principal,
                approved_by=approved_by,
                auth_method=operator_ctx.auth_method if operator_ctx else "shared_operator_secret",
                activation_digest=act_digest,
                environment_revision=env_rev,
                session_revision=sess_rev,
                allowed_targets_json=json.dumps(allowed_targets or []),
                allowed_operation_types_json=json.dumps(allowed_operation_types or []),
                maximum_disruption=max_disruption if max_disruption is not None else 1.0,
                bound_simulation_id=bound_sim,
                bound_strategy_id=bound_strat,
                bound_evidence_revision=bound_ev,
                bound_threat_context_revision=bound_tc,
                bound_operation_digest=bound_dig,
                status="ACTIVE",
                expires_at=exp,
            )
        )
        wf.status = "RUNNING"
        wf.updated_at = now
        paused_stage = wf.stage
        target_resume = (
            "VALIDATING_CONTAINMENT_AUTHORIZATION"
            if paused_stage == "WAITING_FOR_CONTAINMENT_AUTHORIZATION"
            else "WAITING_FOR_ACTIVATION_AUTHORIZATION"
        )
        if paused_stage not in ("WAITING_FOR_CONTAINMENT_AUTHORIZATION", "WAITING_FOR_ACTIVATION_AUTHORIZATION"):
            raise conflict("not_awaiting_authorization", f"Workflow stage {paused_stage} does not accept authorization.")
        lab_controller.bump_context_revision(db, env_id)
        scenario_id = wf.scenario_id
        token = wf.fencing_token

    # Wake existing worker or respawn cleanly if restarted while paused!
    with _workers_lock:
        worker_alive = workflow_id in _active_workers
    if not worker_alive:
        if paused_stage == "WAITING_FOR_CONTAINMENT_AUTHORIZATION":
            _transition_stage(
                env_id, workflow_id, "VALIDATING_CONTAINMENT_AUTHORIZATION",
                wf_status="RUNNING", authorization_deadline_at=None, pending_authorization=None,
            )
        _spawn_worker(rt, scenario_id, workflow_id, token, operator_ctx, resume_from_stage=target_resume)
    else:
        _wake_event(workflow_id).set()
    return get(workflow_id)


def cancel(rt, workflow_id: str, reason: str = "operator_cancelled") -> dict:
    """Request safe workflow cancellation. Post-activation cancels preserve affected run records."""
    env_id = rt.settings.environment_id
    needs_direct_finalize = False
    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None or wf.environment_id != env_id:
            raise not_found("workflow")
        if wf.status in TERMINAL_WORKFLOW_STATUSES:
            return lab_controller.serialize_workflow(wf)
        wf.cancel_requested = True
        wf.status = "CANCEL_REQUESTED"
        wf.error_code = "workflow_cancelled"
        wf.error_message = reason
        wf.updated_at = utcnow()
        lab_controller.bump_context_revision(db, env_id)
        with _workers_lock:
            worker_alive = workflow_id in _active_workers
        if not worker_alive:
            needs_direct_finalize = True

    lab_controller.signal_cancel(workflow_id)
    _wake_event(workflow_id).set()

    if needs_direct_finalize:
        _finalize_terminal(
            rt, env_id, workflow_id, status="CANCELLED", outcome="CANCELLED",
            error_code="workflow_cancelled", error_message=reason, stage_status="CANCELLED",
        )
        with session_scope() as db:
            lab_controller.release_workflow_reservation(db, env_id, workflow_id)
        lab_controller.clear_cancel_event(workflow_id)
    return get(workflow_id)


def execute(rt, scenario_id: str, idempotency_key: str) -> dict:
    """Synchronous wrapper over start() for offline Fixture mode tests."""
    res = start(rt, scenario_id, idempotency_key)
    wf_id = res["workflow_id"]
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        cur = get(wf_id)
        if cur["status"] in TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}:
            return cur
        time.sleep(0.05)
    return get(wf_id)
