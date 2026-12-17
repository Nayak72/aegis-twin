"""Central authoritative LabController inside the AegisTwin modular monolith.

Coordinates:
- Scoped workflow reservation (held across the entire lifecycle including wait/pause stages)
- Short-lived external mutation locks with monotonic persisted fencing tokens
- Write-ahead OperationIntent journaling and startup reconciliation (including CANCEL_REQUESTED & UNCERTAIN ops)
- Coordinated active-workflow cancellation + reset ownership transfer
- Server-enforced LabHealth & recovery eligibility matrix
- Authorization boundary revalidation (pre-mutation check for operator session, GCP principal, revisions, digest, TTL)
- Atomic GET /api/lab/context snapshot with monotonic persisted context_revision
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets
import threading
import time
from contextlib import contextmanager
from datetime import timedelta

from fastapi import Request
from sqlalchemy import select, text

from ..core.changes import environment_revision
from ..core.lab_model import utcnow
from ..database import session_scope
from ..errors import ServiceError, conflict
from ..models import (
    LabBaselineRow,
    IdempotencyRecordRow,
    LabMutationLockRow,
    LabRecoveryRow,
    LabResetRow,
    LabSequenceRow,
    LabWorkflowReservationRow,
    OperationIntentRow,
    ScenarioRunRow,
    ScenarioWorkflowRow,
    WorkflowAuthorizationRow,
)
from . import auth_service
from .workflow_models import (
    ACTIVE_WORKFLOW_STATUSES,
    MUTATING_WORKFLOW_STAGES,
    RESUMABLE_READ_STAGES,
    TERMINAL_WORKFLOW_STATUSES,
    compute_progress_pct,
)

log = logging.getLogger("aegistwin.controller")

_cancel_lock = threading.Lock()
_cancel_events: dict[str, threading.Event] = {}
_resume_handler = None  # registered by scenario_executor on import/startup
_auth_wait_handler = None


def register_resume_handler(fn) -> None:
    global _resume_handler
    _resume_handler = fn


def register_auth_wait_handler(fn) -> None:
    global _auth_wait_handler
    _auth_wait_handler = fn
    _resume_handler = fn


def cancel_event_for(workflow_id: str) -> threading.Event:
    with _cancel_lock:
        ev = _cancel_events.get(workflow_id)
        if ev is None:
            ev = threading.Event()
            _cancel_events[workflow_id] = ev
        return ev


def signal_cancel(workflow_id: str) -> None:
    cancel_event_for(workflow_id).set()


def clear_cancel_event(workflow_id: str) -> None:
    with _cancel_lock:
        _cancel_events.pop(workflow_id, None)


def request_digest(payload: dict) -> str:
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _utc(dt):
    if dt is None:
        return None
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=utcnow().tzinfo)


def next_sequence(db, environment_id: str, name: str) -> int:
    row = db.get(LabSequenceRow, {"environment_id": environment_id, "name": name})
    if row is None:
        row = LabSequenceRow(environment_id=environment_id, name=name, value=1, updated_at=utcnow())
        db.add(row)
        db.flush()
        return 1
    row.value += 1
    row.updated_at = utcnow()
    db.flush()
    return row.value


def current_sequence(db, environment_id: str, name: str) -> int:
    row = db.get(LabSequenceRow, {"environment_id": environment_id, "name": name})
    return row.value if row else 0


def bump_context_revision(db, environment_id: str) -> int:
    return next_sequence(db, environment_id, "context_revision")


def next_fencing_token(db, environment_id: str) -> int:
    return next_sequence(db, environment_id, "fencing_token")


def reserve_idempotent(
    db,
    environment_id: str,
    operation: str,
    idempotency_key: str,
    payload: dict,
) -> dict | None:
    """Return cached response if same key & canonical digest exist; raise 409 on payload mismatch."""
    digest = request_digest(payload)
    existing = db.scalars(
        select(IdempotencyRecordRow).where(
            IdempotencyRecordRow.environment_id == environment_id,
            IdempotencyRecordRow.operation == operation,
            IdempotencyRecordRow.idempotency_key == idempotency_key,
        )
    ).first()
    if existing is not None:
        if existing.request_digest != digest:
            raise conflict(
                "idempotency_conflict",
                "This idempotency key was already used with different request parameters.",
                {"operation": operation, "resource_id": existing.resource_id},
            )
        return json.loads(existing.response_json)
    return None


def save_idempotent(
    db,
    environment_id: str,
    operation: str,
    idempotency_key: str,
    payload: dict,
    resource_id: str,
    response_body: dict,
    status_code: int = 202,
) -> None:
    db.add(
        IdempotencyRecordRow(
            environment_id=environment_id,
            operation=operation,
            idempotency_key=idempotency_key,
            request_digest=request_digest(payload),
            resource_id=resource_id,
            status_code=status_code,
            response_json=json.dumps(response_body, default=str),
            created_at=utcnow(),
        )
    )


def acquire_workflow_reservation(
    db,
    environment_id: str,
    owner_kind: str,
    owner_id: str,
    *,
    scenario_id: str | None = None,
    holder_id: str = "lab-controller",
) -> int:
    """Acquire exclusive lab workflow reservation for the full lifecycle (including wait/pause stages)."""
    # Force SQLite write transaction lock immediately so concurrent starts cannot race past SELECT
    db.execute(text("SELECT 1"))
    cur = db.get(LabWorkflowReservationRow, environment_id)
    if cur is not None:
        raise conflict(
            "workflow_in_progress",
            f"Laboratory is currently reserved by {cur.owner_kind} {cur.owner_id}; wait or coordinate reset.",
            {"owner_kind": cur.owner_kind, "owner_id": cur.owner_id,
             "workflow_id": cur.owner_id if cur.owner_kind == "workflow" else None,
             "scenario_id": cur.scenario_id, "status": cur.status},
        )
    mlock = db.get(LabMutationLockRow, environment_id)
    if mlock is not None:
        raise conflict(
            "mutation_in_progress",
            f"An external mutation ({mlock.operation}) is currently executing.",
            {"owner_id": mlock.owner_id, "operation": mlock.operation},
        )
    token = next_fencing_token(db, environment_id)
    now = utcnow()
    db.add(
        LabWorkflowReservationRow(
            environment_id=environment_id,
            owner_kind=owner_kind,
            owner_id=owner_id,
            scenario_id=scenario_id,
            holder_id=holder_id,
            fencing_token=token,
            status="ACTIVE",
            acquired_at=now,
            heartbeat_at=now,
        )
    )
    bump_context_revision(db, environment_id)
    return token


def release_workflow_reservation(
    db,
    environment_id: str,
    owner_id: str,
    *,
    fencing_token: int | None = None,
) -> bool:
    cur = db.get(LabWorkflowReservationRow, environment_id)
    if cur is None or cur.owner_id != owner_id:
        return False
    if fencing_token is not None and cur.fencing_token != fencing_token:
        return False
    db.delete(cur)
    bump_context_revision(db, environment_id)
    return True


def assert_reservation_active(environment_id: str, owner_id: str, fencing_token: int) -> None:
    """Verify caller still owns the lab reservation and has not been cancelled/superseded."""
    ev = cancel_event_for(owner_id)
    if ev.is_set():
        raise ServiceError(409, "workflow_cancelled", "Workflow cancellation was requested.", {"workflow_id": owner_id})
    with session_scope() as db:
        res = db.get(LabWorkflowReservationRow, environment_id)
        if res is None or res.owner_id != owner_id or res.fencing_token != fencing_token or res.status != "ACTIVE":
            raise ServiceError(
                409,
                "ownership_lost",
                "Workflow reservation was superseded or cancelled.",
                {"owner_id": owner_id, "reservation_status": res.status if res else None},
            )
        res.heartbeat_at = utcnow()
        wf = db.get(ScenarioWorkflowRow, owner_id)
        if wf is not None and wf.cancel_requested:
            raise ServiceError(409, "workflow_cancelled", "Workflow cancellation was requested.", {"workflow_id": owner_id})


@contextmanager
def short_mutation_lock(rt, owner_kind: str, owner_id: str, operation: str, *, fencing_token: int):
    """Acquire the short-lived external mutation lock while keeping workflow reservation distinct and intact."""
    env_id = rt.settings.environment_id
    with rt.exclusive(f"{owner_kind}.{operation}"):
        with session_scope() as db:
            res = db.get(LabWorkflowReservationRow, env_id)
            if res is None or res.owner_id != owner_id or res.fencing_token != fencing_token:
                raise ServiceError(
                    409,
                    "ownership_lost",
                    f"Cannot acquire mutation lock without active {owner_kind} reservation.",
                    {"owner_id": owner_id, "operation": operation},
                )
            if res.status != "ACTIVE":
                raise ServiceError(
                    409,
                    "reservation_not_active",
                    f"Reservation status is {res.status}; mutation aborted.",
                    {"owner_id": owner_id, "status": res.status},
                )
            existing_lock = db.get(LabMutationLockRow, env_id)
            if existing_lock is not None:
                raise conflict(
                    "mutation_in_progress",
                    f"Another external mutation ({existing_lock.operation}) holds the mutation lock.",
                    {"owner_id": existing_lock.owner_id},
                )
            now = utcnow()
            db.add(
                LabMutationLockRow(
                    environment_id=env_id,
                    owner_id=owner_id,
                    operation=operation,
                    holder_id=f"thread-{threading.get_ident()}",
                    fencing_token=fencing_token,
                    acquired_at=now,
                    heartbeat_at=now,
                    expires_at=now + timedelta(seconds=300),
                )
            )
            bump_context_revision(db, env_id)
        try:
            yield
        finally:
            with session_scope() as db:
                mlock = db.get(LabMutationLockRow, env_id)
                if mlock is not None and mlock.owner_id == owner_id and mlock.fencing_token == fencing_token:
                    db.delete(mlock)
                # Note: NEVER releases LabWorkflowReservationRow!
                bump_context_revision(db, env_id)


def begin_operation_intent(
    env_id: str,
    owner_kind: str,
    owner_id: str,
    run_id: str | None,
    fencing_token: int,
    op_digest: str,
    op_index: int,
    op_dict: dict,
    expected_state: dict | None = None,
) -> str:
    """Persist write-ahead operation intent BEFORE invoking any external GCP / adapter mutation."""
    intent_id = f"opint-{secrets.token_hex(12)}"
    now = utcnow()
    with session_scope() as db:
        res = db.get(LabWorkflowReservationRow, env_id)
        mlock = db.get(LabMutationLockRow, env_id)
        if res is None or res.owner_id != owner_id or res.fencing_token != fencing_token:
            raise ServiceError(409, "ownership_lost", "Reservation ownership invalid when logging operation intent.")
        if mlock is None or mlock.owner_id != owner_id or mlock.fencing_token != fencing_token:
            raise ServiceError(409, "mutation_lock_required", "Mutation lock missing when logging operation intent.")
        db.add(
            OperationIntentRow(
                id=intent_id,
                environment_id=env_id,
                owner_kind=owner_kind,
                owner_id=owner_id,
                run_id=run_id,
                fencing_token=fencing_token,
                operation_digest=op_digest,
                op_index=op_index,
                op_json=json.dumps(op_dict, default=str),
                expected_state_json=json.dumps(expected_state or {}, default=str),
                status="INTENT_PENDING",
                result_json="{}",
                created_at=now,
                updated_at=now,
            )
        )
    return intent_id


def finish_operation_intent(intent_id: str, status: str, result_dict: dict) -> None:
    """Record immediate outcome (`APPLIED` or `FAILED`) right after external operation returns."""
    with session_scope() as db:
        row = db.get(OperationIntentRow, intent_id)
        if row is not None:
            row.status = status
            row.result_json = json.dumps(result_dict, default=str)
            row.updated_at = utcnow()


def mark_recovery_required(
    env_id: str,
    *,
    reason: str,
    failed_operation: str,
    workflow_id: str | None = None,
    reset_id: str | None = None,
    run_id: str | None = None,
    uncertain_intent_ids: list[str] | None = None,
    details: dict | None = None,
) -> None:
    """Persist lab-level recovery requirement (survives even with zero active scenario runs)."""
    now = utcnow()
    with session_scope() as db:
        rec = db.get(LabRecoveryRow, env_id)
        existing_uncertain = json.loads(rec.uncertain_intent_ids_json or "[]") if rec else []
        merged_uncertain = sorted(set(existing_uncertain) | set(uncertain_intent_ids or []))
        if rec is None:
            rec = LabRecoveryRow(
                environment_id=env_id,
                required=True,
                reason=reason,
                failed_operation=failed_operation,
                workflow_id=workflow_id,
                reset_id=reset_id,
                run_id=run_id,
                uncertain_intent_ids_json=json.dumps(merged_uncertain),
                details_json=json.dumps(details or {}, default=str),
                updated_at=now,
            )
            db.add(rec)
        else:
            rec.required = True
            rec.reason = reason
            rec.failed_operation = failed_operation
            rec.workflow_id = workflow_id or rec.workflow_id
            rec.reset_id = reset_id or rec.reset_id
            rec.run_id = run_id or rec.run_id
            rec.uncertain_intent_ids_json = json.dumps(merged_uncertain)
            rec.details_json = json.dumps(details or {}, default=str)
            rec.updated_at = now
        if run_id:
            rrow = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.run_id == run_id)).first()
            if rrow:
                rrow.recovery_required = True
                rrow.updated_at = now
        bump_context_revision(db, env_id)


def coordinate_workflow_for_reset(
    rt,
    reset_id: str,
    *,
    wait_seconds: float = 10.0,
) -> tuple[int, str | None]:
    """Explicitly cancel/reconcile an active waiting workflow and transfer lab reservation to reset.

    Raises 409 if an external GCP/Fixture mutation currently holds the short-lived mutation lock and cannot
    finish within wait_seconds.
    """
    env_id = rt.settings.environment_id
    cancelled_wf_id: str | None = None
    with session_scope() as db:
        res = db.get(LabWorkflowReservationRow, env_id)
        if res is None:
            token = acquire_workflow_reservation(db, env_id, "reset", reset_id, holder_id="lab-reset")
            return token, None
        if res.owner_kind != "workflow":
            raise conflict(
                "workflow_in_progress",
                f"Cannot transfer ownership from {res.owner_kind} {res.owner_id}.",
                {"owner_kind": res.owner_kind, "owner_id": res.owner_id},
            )
        cancelled_wf_id = res.owner_id
        res.status = "CANCELLING"
        wf = db.get(ScenarioWorkflowRow, cancelled_wf_id)
        if wf and wf.status not in TERMINAL_WORKFLOW_STATUSES:
            wf.cancel_requested = True
            wf.status = "CANCEL_REQUESTED"
            wf.updated_at = utcnow()
        bump_context_revision(db, env_id)

    signal_cancel(cancelled_wf_id)

    deadline = time.monotonic() + wait_seconds
    while time.monotonic() < deadline:
        with session_scope() as db:
            mlock = db.get(LabMutationLockRow, env_id)
            wf = db.get(ScenarioWorkflowRow, cancelled_wf_id)
            if mlock is None and (wf is None or wf.status in TERMINAL_WORKFLOW_STATUSES or wf.stage in (
                "WAITING_FOR_ACTIVATION_AUTHORIZATION",
                "WAITING_FOR_EVIDENCE",
                "WAITING_FOR_CONTAINMENT_AUTHORIZATION",
                "VALIDATING_ENVIRONMENT",
            )):
                res = db.get(LabWorkflowReservationRow, env_id)
                if wf is not None and wf.status not in TERMINAL_WORKFLOW_STATUSES:
                    # Cancel safely before ownership transfer; preserve run record if already activated
                    now = utcnow()
                    stages = json.loads(wf.stage_states_json or "{}")
                    if wf.stage in stages and stages[wf.stage].get("status") in ("PENDING", "RUNNING"):
                        stages[wf.stage]["status"] = "CANCELLED"
                        stages[wf.stage]["finished_at"] = now.isoformat()
                    wf.stage_states_json = json.dumps(stages)
                    wf.status = "CANCELLED"
                    wf.outcome = "CANCELLED"
                    wf.error_code = "cancelled_for_reset"
                    wf.error_message = f"Cancelled for coordinated Lab Reset ({reset_id})."
                    wf.updated_at = now
                token = next_fencing_token(db, env_id)
                if res is not None:
                    res.owner_kind = "reset"
                    res.owner_id = reset_id
                    res.scenario_id = None
                    res.holder_id = "lab-reset"
                    res.fencing_token = token
                    res.status = "ACTIVE"
                    res.heartbeat_at = utcnow()
                else:
                    token = acquire_workflow_reservation(db, env_id, "reset", reset_id, holder_id="lab-reset")
                bump_context_revision(db, env_id)
                return token, cancelled_wf_id
        time.sleep(0.05)

    raise conflict(
        "mutation_in_flight",
        "An active external mutation did not finish in time for coordinated reset; retry after it completes.",
        {"workflow_id": cancelled_wf_id},
    )


def validate_boundary_authorization(
    rt,
    *,
    purpose: str,
    workflow_id: str | None,
    run_id: str | None,
    expected_env_revision: str,
    expected_session_revision: str,
    expected_op_digest: str,
    operator_ctx: auth_service.OperatorContext | None,
    simulation_id: str | None = None,
    strategy_id: str | None = None,
    evidence_revision: str | None = None,
    threat_context_revision: str | None = None,
    expected_disruption: float | None = None,
    target_ids: list[str] | None = None,
    op_types: list[str] | None = None,
) -> WorkflowAuthorizationRow | None:
    """Revalidate authorization, operator identity, GCP principal, revisions, digest, and expiry at mutation boundary."""
    env_id = rt.settings.environment_id
    if rt.settings.is_fixture:
        return None
    gcp_principal = _check_operator_still_valid(rt, operator_ctx)
    now = utcnow()
    failure: ServiceError | None = None
    consumed_auth: WorkflowAuthorizationRow | None = None

    with session_scope() as db:
        q = select(WorkflowAuthorizationRow).where(
            WorkflowAuthorizationRow.environment_id == env_id,
            WorkflowAuthorizationRow.purpose == purpose,
            WorkflowAuthorizationRow.status == "ACTIVE",
        )
        if workflow_id:
            q = q.where(WorkflowAuthorizationRow.workflow_id == workflow_id)
        rows = db.scalars(q.order_by(WorkflowAuthorizationRow.created_at.desc())).all()
        if not rows:
            raise ServiceError(409, "authorization_required", f"No active {purpose} authorization exists.", {"purpose": purpose})

        auth = rows[0]
        if _utc(auth.expires_at) <= now:
            auth.status = "EXPIRED"
            failure = ServiceError(409, "authorization_expired", f"The {purpose} authorization expired; re-authorize.", {"auth_id": auth.id})
        elif (auth.project_id or auth.account_id) != rt.settings.firebase_project_id or auth.region != rt.lab.region:
            auth.status = "INVALIDATED"
            failure = ServiceError(409, "authorization_scope_mismatch", "Authorization project/region mismatch.")
        elif not (auth.cloud_principal or auth.aws_principal_arn) or not gcp_principal or (auth.cloud_principal or auth.aws_principal_arn) != gcp_principal:
            auth.status = "INVALIDATED"
            failure = ServiceError(403, "principal_mismatch", "Firebase execution principal changed since authorization.")
        elif auth.environment_revision != expected_env_revision or auth.session_revision != expected_session_revision:
            auth.status = "INVALIDATED"
            failure = ServiceError(
                409,
                "authorization_stale_revision",
                "Environment or session state changed since authorization; re-preview/re-authorize required.",
                {"purpose": purpose, "auth_id": auth.id},
            )
        elif purpose == "containment":
            allowed_targets = set(json.loads(auth.allowed_targets_json or "[]"))
            allowed_ops = set(json.loads(auth.allowed_operation_types_json or "[]"))
            if auth.bound_simulation_id and simulation_id and auth.bound_simulation_id != simulation_id:
                auth.status = "INVALIDATED"
                failure = ServiceError(409, "authorization_stale_simulation", "Simulation changed since containment authorization.")
            elif auth.bound_strategy_id and strategy_id and auth.bound_strategy_id != strategy_id:
                auth.status = "INVALIDATED"
                failure = ServiceError(409, "authorization_strategy_mismatch", "Selected strategy differs from authorized strategy.")
            elif auth.bound_evidence_revision and evidence_revision and auth.bound_evidence_revision != evidence_revision:
                auth.status = "INVALIDATED"
                failure = ServiceError(409, "authorization_stale_evidence", "Evidence revision changed since authorization.")
            elif auth.bound_threat_context_revision and threat_context_revision and auth.bound_threat_context_revision != threat_context_revision:
                auth.status = "INVALIDATED"
                failure = ServiceError(409, "authorization_stale_threat_context", "Threat context changed since authorization.")
            elif auth.bound_operation_digest and auth.bound_operation_digest != expected_op_digest:
                auth.status = "INVALIDATED"
                failure = ServiceError(409, "authorization_digest_mismatch", "Planned containment operations do not match authorized digest.")
            elif auth.maximum_disruption is not None and expected_disruption is not None and expected_disruption > auth.maximum_disruption + 1e-9:
                failure = ServiceError(409, "disruption_exceeds_authorization", "Containment disruption exceeds approved maximum envelope.")
            elif allowed_targets and target_ids and not set(target_ids).issubset(allowed_targets):
                failure = ServiceError(409, "target_outside_authorization", "Containment targets fall outside authorized scope.")
            elif allowed_ops and op_types and not set(op_types).issubset(allowed_ops):
                failure = ServiceError(409, "op_outside_authorization", "Containment operation types fall outside authorized scope.")
        elif auth.activation_digest and auth.activation_digest != expected_op_digest:
            auth.status = "INVALIDATED"
            failure = ServiceError(409, "authorization_digest_mismatch", f"Planned {purpose} operations changed since authorization.")

        if failure is None:
            auth.status = "CONSUMED"
            auth.consumed_at = now
            consumed_auth = auth

    if failure is not None:
        raise failure
    return consumed_auth


def has_active_authorization(env_id: str, workflow_id: str, purpose: str) -> bool:
    """Non-consuming lookup: is an unexpired ACTIVE authorization bound to this workflow for ``purpose``?"""
    now = utcnow()
    with session_scope() as db:
        rows = db.scalars(
            select(WorkflowAuthorizationRow).where(
                WorkflowAuthorizationRow.environment_id == env_id,
                WorkflowAuthorizationRow.workflow_id == workflow_id,
                WorkflowAuthorizationRow.purpose == purpose,
                WorkflowAuthorizationRow.status == "ACTIVE",
            )
        ).all()
        return any(_utc(r.expires_at) > now for r in rows)


def _check_operator_still_valid(rt, operator_ctx: auth_service.OperatorContext | None) -> str:
    if operator_ctx is None or not operator_ctx.authenticated:
        raise ServiceError(401, "operator_session_required", "Authenticated operator session required at mutation boundary.")
    if operator_ctx.session_id and not auth_service.session_is_active(operator_ctx.session_id):
        raise ServiceError(401, "operator_session_invalid", "The authorizing operator session expired or was revoked.")
    op_check = rt.adapter.validate_operator() if hasattr(rt.adapter, "validate_operator") else {"status": "PASS", "principal": ""}
    if op_check.get("status") != "PASS":
        raise ServiceError(403, "firebase_operator_invalid", op_check.get("detail") or "Firebase principal validation failed.")
    principal = op_check.get("principal") or op_check.get("caller_principal") or ""
    if not principal:
        raise ServiceError(403, "firebase_operator_invalid", "The effective Firebase operator principal could not be verified.")
    return principal


def revalidate_consumed_authorization(
    rt,
    *,
    auth_id: str | None,
    workflow_id: str,
    purpose: str,
    operator_ctx: auth_service.OperatorContext | None,
    expected_digest: str | None = None,
) -> None:
    """Re-check an authorization already consumed at its VALIDATING_* gate before a LATER external mutation of the
    same authorized plan (e.g. ACTIVATING_SCENARIO after RESTORING_BASELINE). Never re-consumes; fails closed if the
    authorization expired, was invalidated, belongs to another workflow, or the operator / GCP principal changed."""
    if rt.settings.is_fixture:
        return
    gcp_principal = _check_operator_still_valid(rt, operator_ctx)
    if not auth_id:
        raise ServiceError(409, "authorization_required", f"No consumed {purpose} authorization is recorded for this workflow.")
    now = utcnow()
    with session_scope() as db:
        auth = db.get(WorkflowAuthorizationRow, auth_id)
        if auth is None or auth.workflow_id != workflow_id or auth.purpose != purpose or auth.environment_id != rt.settings.environment_id:
            raise ServiceError(409, "authorization_required", f"The {purpose} authorization does not belong to this workflow.")
        if auth.status != "CONSUMED":
            raise ServiceError(409, "authorization_invalidated", f"The {purpose} authorization is {auth.status}; re-authorize.")
        if _utc(auth.expires_at) <= now:
            auth.status = "EXPIRED"
            raise ServiceError(409, "authorization_expired", f"The {purpose} authorization expired before the next mutation.")
        if (auth.project_id or auth.account_id) != rt.settings.firebase_project_id or auth.region != rt.lab.region:
            raise ServiceError(409, "authorization_scope_mismatch", "Authorization project/region mismatch.")
        if not (auth.cloud_principal or auth.aws_principal_arn) or not gcp_principal or (auth.cloud_principal or auth.aws_principal_arn) != gcp_principal:
            raise ServiceError(403, "principal_mismatch", "Firebase execution principal changed since authorization.")
        if expected_digest and auth.activation_digest and auth.activation_digest != expected_digest:
            raise ServiceError(409, "authorization_digest_mismatch", "Planned operations changed since authorization.")


def set_baseline_state(
    db,
    env_id: str,
    *,
    verified: bool,
    status: str,
    baseline_revision: str | None = None,
    temporary_protection: bool = False,
    details: dict | None = None,
) -> None:
    now = utcnow()
    row = db.get(LabBaselineRow, env_id)
    if row is None:
        db.add(
            LabBaselineRow(
                environment_id=env_id,
                verified=verified,
                status=status,
                baseline_revision=baseline_revision,
                temporary_protection=temporary_protection,
                details_json=json.dumps(details or {}, default=str),
                verified_at=now if verified else None,
                updated_at=now,
            )
        )
    else:
        row.verified = verified
        row.status = status
        row.baseline_revision = baseline_revision or row.baseline_revision
        row.temporary_protection = temporary_protection
        row.details_json = json.dumps(details or {}, default=str)
        if verified:
            row.verified_at = now
        row.updated_at = now


def ensure_fixture_baseline_verified(rt) -> None:
    """Fixture startup automatically executes and persists deterministic offline baseline verification."""
    if not rt.settings.is_fixture:
        return
    from . import lab_reset

    env_id = rt.settings.environment_id
    env = rt.environment(fresh=True)
    sessions = lab_reset.known_sessions(environment_id=env_id)
    actual = lab_reset.actual_verification(rt, env, sessions)
    check = lab_reset.verify_reset(env, rt.lab, True, sessions, actual=actual, fixture=True)
    ok = bool(check["baseline_verified"])
    temp_prot = bool(check.get("temporary_protection"))
    status = ("BASELINE_WITH_SESSION_PROTECTION" if temp_prot else "BASELINE_VERIFIED") if ok else "BASELINE_UNVERIFIED"
    with session_scope() as db:
        set_baseline_state(
            db,
            env_id,
            verified=ok,
            status=status,
            baseline_revision=environment_revision(env),
            temporary_protection=temp_prot,
            details={"startup_fixture_check": True, "warnings": check.get("warnings", [])},
        )


def ensure_startup_baseline_verified(rt) -> None:
    """Read-only Live Firebase baseline check when cloud matches approved baseline and HTTP Document Service is live."""
    if rt.settings.is_fixture:
        return
    import requests
    from ..core.changes import restore_baseline_ops
    from . import lab_reset

    env_id = rt.settings.environment_id
    env = rt._env
    if env is None or env.guardrail_visibility not in ("complete", "standalone_no_org"):
        return
    cur_rev = environment_revision(env)
    with session_scope() as db:
        rec = db.get(LabRecoveryRow, env_id)
        if rec is not None and rec.required:
            return
        baseline = db.get(LabBaselineRow, env_id)
        if baseline is not None and baseline.verified and baseline.baseline_revision == cur_rev:
            return

    sessions = lab_reset.known_sessions(environment_id=env_id)
    ops = restore_baseline_ops(env, rt.lab, preserve_session_protection=True)
    if ops:
        return  # Cloud drifted from approved baseline -> keep BASELINE_UNVERIFIED cleanly

    # Wait briefly for uvicorn to bind the local HTTP Document Service port before firing real HTTP probes
    base_url = (rt.settings.local_document_service_url or "").rstrip("/")
    if base_url:
        ready = False
        for _ in range(10):
            try:
                r = requests.get(f"{base_url}/healthz", timeout=1.5)
                if r.status_code == 200:
                    ready = True
                    break
            except requests.RequestException:
                time.sleep(0.5)
        if not ready:
            return  # Non-HTTP TestClient or server not listening yet -> leave BASELINE_UNVERIFIED cleanly

    with rt.exclusive("startup_baseline_verification"):
        with session_scope() as db:
            if db.get(LabRecoveryRow, env_id) is not None and db.get(LabRecoveryRow, env_id).required:
                return
        env = rt.environment(fresh=True)
        cur_rev = environment_revision(env)
        sessions = lab_reset.known_sessions(environment_id=env_id)
        if restore_baseline_ops(env, rt.lab, preserve_session_protection=True):
            return
        actual = lab_reset.actual_verification(rt, env, sessions)
        check = lab_reset.verify_reset(env, rt.lab, True, sessions, actual=actual, fixture=False)
        ok = bool(check["baseline_verified"])
        temp_prot = bool(check.get("temporary_protection"))
        status = ("BASELINE_WITH_SESSION_PROTECTION" if temp_prot else "BASELINE_VERIFIED") if ok else "BASELINE_UNVERIFIED"
        with session_scope() as db:
            set_baseline_state(
                db,
                env_id,
                verified=ok,
                status=status,
                baseline_revision=cur_rev if ok else None,
                temporary_protection=temp_prot,
                details={"startup_live_readonly_check": True, "warnings": check.get("warnings", [])},
            )
            bump_context_revision(db, env_id)


def derive_lab_health(db, env_id: str, rt, active_run: ScenarioRunRow | None = None) -> tuple[str, dict]:
    """Compute canonical server-side LabHealth and recovery metadata inside the read snapshot."""
    if not rt.settings.is_fixture and rt.last_discovery_error:
        return "ENVIRONMENT_UNAVAILABLE", {"required": False, "reason": rt.last_discovery_error, "uncertain_intents": []}

    uncertain = db.scalars(
        select(OperationIntentRow.id).where(
            OperationIntentRow.environment_id == env_id,
            OperationIntentRow.status == "UNCERTAIN",
        )
    ).all()
    rec = db.get(LabRecoveryRow, env_id)
    mlock = db.get(LabMutationLockRow, env_id)
    baseline = db.get(LabBaselineRow, env_id)
    last_reset = db.scalars(
        select(LabResetRow)
        .where(LabResetRow.environment_id == env_id)
        .order_by(LabResetRow.created_at.desc())
        .limit(1)
    ).first()

    if (rec is not None and rec.required) or uncertain or (active_run is not None and active_run.recovery_required):
        # A verified reset keeps its audit record. It does not describe a later failure.
        if rec is not None and not rec.required:
            rec = None
        reason = rec.reason if rec else None
        if not reason and uncertain:
            reason = "A previous external operation has an uncertain outcome; verify and reset the laboratory."
        return "RECOVERY_REQUIRED", {
            "required": True,
            "reason": reason or "Unresolved mutation recovery is required.",
            "failed_operation": rec.failed_operation if rec else None,
            "uncertain_intents": list(uncertain),
            "workflow_id": rec.workflow_id if rec else None,
            "reset_id": rec.reset_id if rec else None,
            "run_id": (rec.run_id if rec else None) or (active_run.run_id if active_run else None),
            "details": json.loads(rec.details_json or "{}") if rec else {},
        }

    if mlock is not None:
        return "MUTATION_IN_PROGRESS", {"required": False, "operation": mlock.operation, "uncertain_intents": []}

    if last_reset is not None and last_reset.outcome == "RESTORED_UNVERIFIED" and active_run is None and not (baseline and baseline.verified):
        return "BASELINE_UNVERIFIED", {
            "required": False,
            "reason": "Last reset restored configuration but baseline verification could not be confirmed; run baseline reverify or reset.",
            "reset_id": last_reset.id,
            "uncertain_intents": [],
        }

    if active_run is not None:
        return "SCENARIO_ACTIVE", {"required": False, "run_id": active_run.run_id, "uncertain_intents": []}

    if last_reset is not None and (
        last_reset.outcome == "RESET_VERIFIED_WITH_TEMPORARY_PROTECTION"
        or (last_reset.known_sessions_contained and json.loads(last_reset.details_json or "{}").get("active_sessions_protected"))
    ):
        return "BASELINE_WITH_SESSION_PROTECTION", {"required": False, "uncertain_intents": []}

    if baseline is not None and baseline.verified:
        cached_env = getattr(rt, "_env", None)
        if cached_env is not None:
            cur_rev = environment_revision(cached_env)
            if cached_env.guardrail_visibility not in ("complete", "standalone_no_org") or cached_env.discovery_status == "failed":
                return "BASELINE_UNVERIFIED", {
                    "required": False,
                    "reason": "Security Rules or environment visibility degraded since last baseline verification; reverify or reset.",
                    "baseline_revision": baseline.baseline_revision,
                    "current_revision": cur_rev,
                    "uncertain_intents": [],
                }
            if baseline.baseline_revision and cur_rev != baseline.baseline_revision:
                return "BASELINE_UNVERIFIED", {
                    "required": False,
                    "reason": "Cloud environment revision drifted since last baseline verification; run Baseline Reverify or Lab Reset.",
                    "baseline_revision": baseline.baseline_revision,
                    "current_revision": cur_rev,
                    "uncertain_intents": [],
                }
        return baseline.status, {"required": False, "uncertain_intents": [], "baseline_revision": baseline.baseline_revision}

    return "BASELINE_UNVERIFIED", {
        "required": False,
        "reason": "Baseline has not been verified yet; run Baseline Reverify or Lab Reset.",
        "uncertain_intents": [],
    }


def assert_operation_eligible(db, env_id: str, rt, operation: str) -> str:
    """Server-enforced eligibility matrix (operation x LabHealth x ownership).

    Ownership is checked FIRST and independently of lab health: the persistent LabWorkflowReservationRow spans a
    workflow's whole lifecycle (including evidence/authorization waits), while LabMutationLockRow covers only a
    short external mutation. A free mutation lock never lets a new scenario, rollback or reset bypass an active
    workflow reservation; a reset may take over a workflow only through coordinate_workflow_for_reset().
    """
    res = db.get(LabWorkflowReservationRow, env_id)
    mlock = db.get(LabMutationLockRow, env_id)
    if mlock is not None and operation in ("workflow_start", "rollback", "reset", "containment"):
        raise conflict("mutation_in_progress", f"An external mutation ({mlock.operation}) is currently executing.",
                       {"owner_id": mlock.owner_id, "operation": mlock.operation})
    if res is not None and operation in ("workflow_start", "rollback", "reset"):
        raise conflict(
            "workflow_in_progress",
            f"Laboratory is currently reserved by {res.owner_kind} {res.owner_id}; wait, cancel it, or use a coordinated reset.",
            {"owner_kind": res.owner_kind, "owner_id": res.owner_id,
             "workflow_id": res.owner_id if res.owner_kind == "workflow" else None,
             "scenario_id": res.scenario_id, "status": res.status},
        )

    active_run = db.scalars(
        select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.active == True)  # noqa: E712
    ).first()
    health, rec_info = derive_lab_health(db, env_id, rt, active_run)
    if health == "ENVIRONMENT_UNAVAILABLE" and operation in ("workflow_start", "containment", "reset", "rollback"):
        raise ServiceError(503, "environment_unavailable", rec_info.get("reason") or "Firebase Spark environment unavailable.")
    if health in ("RECOVERY_REQUIRED", "BASELINE_UNVERIFIED"):
        if operation in ("workflow_start", "containment"):
            raise ServiceError(
                409,
                health.lower(),
                f"Lab is in {health}; resolve recovery via Lab Reset or read-only Baseline Reverify before starting scenarios.",
                {"lab_health": health, "recovery": rec_info},
            )
        if operation == "rollback" and (health == "BASELINE_UNVERIFIED" or rec_info.get("uncertain_intents")):
            # Rollback restores a recorded pre-change snapshot; with unresolved UNCERTAIN operations the current
            # state is unknown, so only an authorized Lab Reset (restore + verify) may proceed.
            raise ServiceError(409, health.lower(), "Rollback is unavailable until recovery is resolved by Lab Reset.",
                               {"lab_health": health, "recovery": rec_info})
    if health in ("BASELINE_VERIFIED", "BASELINE_WITH_TEMPORARY_PROTECTION", "BASELINE_WITH_SESSION_PROTECTION") and operation == "rollback":
        raise conflict("nothing_to_rollback", "No active containment run to roll back.")
    return health


def eligibility(db, env_id: str, rt, operator_authenticated: bool) -> dict:
    """The same matrix as assert_operation_eligible(), evaluated for every operation (for GET /api/lab/context)."""
    out = {}
    for op in ("workflow_start", "reset", "rollback"):
        try:
            assert_operation_eligible(db, env_id, rt, op)
            out[op] = {"allowed": True, "code": None}
        except ServiceError as exc:
            out[op] = {"allowed": False, "code": exc.code, "message": exc.message}
    needs_login = not rt.settings.is_fixture and not operator_authenticated
    dry_block = not rt.settings.is_fixture and rt.settings.dry_run
    for op in out:
        if out[op]["allowed"] and dry_block:
            out[op] = {"allowed": False, "code": "dry_run_blocked", "message": "AEGIS_DRY_RUN=true blocks Live Firebase mutations."}
        elif out[op]["allowed"] and needs_login:
            out[op] = {"allowed": False, "code": "operator_session_required", "message": "Sign in as an operator first."}
    return out


def serialize_workflow(row: ScenarioWorkflowRow) -> dict:
    stages = json.loads(row.stage_states_json or "{}")
    # Earlier versions left this display state running after a recorded verification completed.
    # Correct the returned timeline without rewriting the historical workflow or frozen report.
    verification = stages.get("VERIFYING_OUTCOME")
    if (row.status == "COMPLETED" and row.stage == "REPORT_READY" and row.security_status
            and verification and verification.get("status") == "RUNNING"):
        verification["status"] = "COMPLETED"
        verification["finished_at"] = (stages.get("GENERATING_REPORT") or {}).get("started_at") or row.updated_at.isoformat()
    details = json.loads(row.details_json or "{}")
    return {
        "workflow_id": row.id,
        "environment_id": row.environment_id,
        "scenario_id": row.scenario_id,
        "mode": row.mode,
        "status": row.status,
        "stage": row.stage,
        "outcome": row.outcome,
        "progress_pct": compute_progress_pct(stages, row.status),
        "stage_states": stages,
        "run_id": row.run_id,
        "simulation_id": row.simulation_id,
        "recommended_strategy_id": row.recommended_strategy_id,
        "executed_strategy_id": row.executed_strategy_id,
        "environment_revision": row.environment_revision,
        "evidence_revision": row.evidence_revision,
        "threat_context_revision": row.threat_context_revision,
        "session_context_revision": row.session_context_revision,
        "dependency_revision": row.dependency_revision,
        "security_status": row.security_status,
        "availability_status": row.availability_status,
        "report_status": row.report_status,
        "report_revision_id": row.report_revision_id,
        "recovery_required": row.recovery_required,
        "cancel_requested": row.cancel_requested,
        "authorization_deadline_at": row.authorization_deadline_at.isoformat() if row.authorization_deadline_at else None,
        "error_code": row.error_code,
        "error_message": row.error_message,
        "created_at": row.created_at.isoformat(),
        "updated_at": row.updated_at.isoformat(),
        **details,
    }


def get_context(rt, request: Request | None = None, viewed_run_id: str | None = None) -> dict:
    """Atomic coherent snapshot of laboratory execution state consumed by all React pages."""
    env_id = rt.settings.environment_id
    op_sess = auth_service.session_status(request, rt.settings)
    with session_scope() as db:
        ctx_rev = current_sequence(db, env_id, "context_revision")
        res = db.get(LabWorkflowReservationRow, env_id)
        mlock = db.get(LabMutationLockRow, env_id)
        active_run = db.scalars(
            select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.active == True)  # noqa: E712
        ).first()
        active_wf = None
        if res is not None and res.owner_kind == "workflow":
            active_wf = db.get(ScenarioWorkflowRow, res.owner_id)
        if active_wf is None:
            active_wf = db.scalars(
                select(ScenarioWorkflowRow)
                .where(ScenarioWorkflowRow.environment_id == env_id, ScenarioWorkflowRow.status.in_(ACTIVE_WORKFLOW_STATUSES))
                .order_by(ScenarioWorkflowRow.created_at.desc())
                .limit(1)
            ).first()
        latest_wf = active_wf or db.scalars(
            select(ScenarioWorkflowRow)
            .where(ScenarioWorkflowRow.environment_id == env_id)
            .order_by(ScenarioWorkflowRow.created_at.desc())
            .limit(1)
        ).first()
        latest_reset = db.scalars(
            select(LabResetRow)
            .where(LabResetRow.environment_id == env_id)
            .order_by(LabResetRow.created_at.desc())
            .limit(1)
        ).first()
        lab_health, rec_info = derive_lab_health(db, env_id, rt, active_run)

        # Ensure coherent (active_workflow_id, active_run_id, active_scenario_id)
        if active_wf is not None:
            active_wf_id = active_wf.id
            active_run_id = active_wf.run_id
            active_scenario_id = active_wf.scenario_id
        elif active_run is not None:
            active_wf_id = active_run.workflow_id
            active_run_id = active_run.run_id
            active_scenario_id = active_run.scenario_id
        else:
            active_wf_id = None
            active_run_id = None
            active_scenario_id = None

        cached_env = rt._env
        env_rev = environment_revision(cached_env) if cached_env else None

        matrix = eligibility(db, env_id, rt, bool(op_sess.get("authenticated")))
        can_start = matrix["workflow_start"]["allowed"]
        # A reset may also take over a workflow that is only waiting (coordinated cancel + ownership transfer).
        waiting_workflow = (
            res is not None and res.owner_kind == "workflow" and mlock is None and active_wf is not None
            and active_wf.status in ("WAITING_FOR_EVIDENCE", "WAITING_FOR_AUTHORIZATION")
        )
        can_coordinated_reset = bool(waiting_workflow and (rt.settings.is_fixture or op_sess.get("authenticated"))
                                     and not (not rt.settings.is_fixture and rt.settings.dry_run))
        can_reset = matrix["reset"]["allowed"] or can_coordinated_reset

        return {
            "context_revision": ctx_rev,
            "environment_id": env_id,
            "provider": "firebase",
            "mode": rt.settings.mode,
            "mode_label": rt.settings.mode_label,
            "lab_health": lab_health,
            "dry_run": rt.settings.dry_run,
            "dry_run_blocked": (not rt.settings.is_fixture and rt.settings.dry_run),
            "cloud_connection": "not_applicable" if rt.settings.is_fixture else (
                "connected" if (cached_env is not None and rt.last_discovery_error is None) else "disconnected"
            ),
            "guardrail_visibility": getattr(cached_env, "guardrail_visibility", None) if cached_env else None,
            "environment_revision": env_rev,
            "active_workflow_id": active_wf_id,
            "active_run_id": active_run_id,
            "active_scenario_id": active_scenario_id,
            "viewed_run_id": viewed_run_id or active_run_id,
            "active_workflow": serialize_workflow(active_wf) if active_wf else None,
            "latest_workflow": serialize_workflow(latest_wf) if latest_wf else None,
            "active_run": {
                "run_id": active_run.run_id,
                "scenario_id": active_run.scenario_id,
                "status": active_run.status,
                "workflow_id": active_run.workflow_id,
                "simulation_id": active_run.simulation_id,
            } if active_run else None,
            "reservation": {
                "owner_kind": res.owner_kind,
                "owner_id": res.owner_id,
                "scenario_id": res.scenario_id,
                "status": res.status,
                "fencing_token": res.fencing_token,
            } if res else None,
            "mutation_lock": {
                "owner_id": mlock.owner_id,
                "operation": mlock.operation,
            } if mlock else None,
            "reset": {
                "reset_id": latest_reset.id,
                "status": latest_reset.status,
                "stage": latest_reset.stage,
                "outcome": latest_reset.outcome,
                "baseline_verified": latest_reset.baseline_verified,
            } if latest_reset else None,
            "recovery": rec_info,
            "monitoring": dict(rt.monitor),
            "operator_session": op_sess,
            "mutation_eligibility": {
                "can_start_workflow": bool(can_start),
                "can_reset": bool(can_reset),
                "reset_requires_coordination": bool(can_coordinated_reset and not matrix["reset"]["allowed"]),
                "can_rollback": bool(matrix["rollback"]["allowed"]),
                "blockers": {op: v.get("code") for op, v in matrix.items() if not v["allowed"]},
                "can_reverify_baseline": lab_health in (
                    "RECOVERY_REQUIRED",
                    "BASELINE_UNVERIFIED",
                    "BASELINE_VERIFIED",
                    "BASELINE_WITH_TEMPORARY_PROTECTION",
                    "BASELINE_WITH_SESSION_PROTECTION",
                ),
                "requires_operator_login": (not rt.settings.is_fixture and not op_sess.get("authenticated")),
            },
        }


def reverify_baseline(rt, operator_ctx: auth_service.OperatorContext, reason: str = "operator_requested") -> dict:
    from contextlib import nullcontext
    quota_scope = rt.adapter.recovery_quota() if hasattr(rt.adapter, "recovery_quota") else nullcontext()
    with quota_scope, rt.exclusive("baseline_reverification"):
        return _reverify_baseline_impl(rt, operator_ctx, reason)


def _reverify_baseline_impl(rt, operator_ctx: auth_service.OperatorContext, reason: str = "operator_requested") -> dict:
    """Read-only baseline reverification.

    NEVER clears recovery_required while ANY UNCERTAIN OperationIntentRow remains unresolved or any baseline check fails.
    """
    env_id = rt.settings.environment_id
    with session_scope() as db:
        mlock = db.get(LabMutationLockRow, env_id)
        if mlock is not None:
            raise conflict("mutation_in_progress", "Cannot reverify baseline while an external mutation is executing.")
        uncertain = db.scalars(
            select(OperationIntentRow.id).where(
                OperationIntentRow.environment_id == env_id,
                OperationIntentRow.status == "UNCERTAIN",
            )
        ).all()
        if uncertain:
            raise conflict(
                "uncertain_operations_unresolved",
                "Cannot clear recovery_required while uncertain external operations remain; execute an authorized Lab Reset to restore and verify.",
                {"uncertain_intent_ids": list(uncertain)},
            )
        active_run = db.scalars(
            select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.active == True)  # noqa: E712
        ).first()
        if active_run is not None:
            raise conflict(
                "active_run_exists",
                "An active scenario run exists; use Lab Reset to restore baseline cleanly.",
                {"run_id": active_run.run_id},
            )

    from . import lab_reset

    env = rt.environment(fresh=True)
    sessions = lab_reset.known_sessions(environment_id=env_id)
    actual = lab_reset.actual_verification(rt, env, sessions)
    check = lab_reset.verify_reset(env, rt.lab, True, sessions, actual=actual, fixture=rt.settings.is_fixture)
    ok = bool(check["baseline_verified"])
    temp_prot = bool(check.get("temporary_protection"))

    with session_scope() as db:
        rec = db.get(LabRecoveryRow, env_id)
        if ok:
            set_baseline_state(
                db,
                env_id,
                verified=True,
                status="BASELINE_WITH_SESSION_PROTECTION" if temp_prot else "BASELINE_VERIFIED",
                baseline_revision=environment_revision(env),
                temporary_protection=temp_prot,
                details={"reason": reason, "operator": operator_ctx.operator_name},
            )
            if rec is not None:
                rec.required = False
                rec.reason = f"Baseline reverified cleanly ({reason}) by {operator_ctx.operator_name}"
                rec.updated_at = utcnow()
            latest_reset = db.scalars(
                select(LabResetRow).where(LabResetRow.environment_id == env_id).order_by(LabResetRow.created_at.desc()).limit(1)
            ).first()
            if latest_reset and latest_reset.outcome == "RESTORED_UNVERIFIED":
                latest_reset.outcome = "RESET_VERIFIED_WITH_TEMPORARY_PROTECTION" if temp_prot else "RESET_VERIFIED"
                latest_reset.baseline_verified = True
                latest_reset.legitimate_services_verified = True
                latest_reset.known_sessions_contained = check.get("known_sessions_contained") != "FAIL"
                latest_reset.updated_at = utcnow()
        else:
            set_baseline_state(db, env_id, verified=False, status="BASELINE_UNVERIFIED", details={"warnings": check.get("warnings", [])})
            if rec is None:
                rec = LabRecoveryRow(environment_id=env_id, required=True, reason="Baseline reverify failed",
                                     failed_operation="baseline.reverify", updated_at=utcnow())
                db.add(rec)
            else:
                rec.required = True
                rec.reason = "Baseline reverify failed: " + "; ".join(check.get("warnings", [])[:2])
                rec.updated_at = utcnow()
        bump_context_revision(db, env_id)
    return {"verified": ok, "checks": check, "environment_revision": environment_revision(env)}


def finalize_report_stages(rt, workflow_id: str) -> None:
    """For a workflow already settled in a terminal status OUTSIDE its worker (coordinated reset cancel, startup
    reconciliation): build its immutable summary and move the stage through GENERATING_REPORT -> REPORT_READY,
    preserving the terminal status/outcome (a report never turns CANCELLED/INTERRUPTED into success)."""
    from . import report_service

    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        if wf is None:
            return
        status, outcome = wf.status, wf.outcome or wf.status
    try:
        report_service.generate_workflow_report(rt, workflow_id, terminal_status=status, terminal_outcome=outcome)
    except Exception as exc:  # noqa: BLE001 - report failure never hides the workflow outcome
        report_service.record_report_failure(workflow_id, f"{type(exc).__name__}: {exc}")
        return
    now = utcnow().isoformat()
    with session_scope() as db:
        wf = db.get(ScenarioWorkflowRow, workflow_id)
        stages = json.loads(wf.stage_states_json or "{}")
        for st in ("GENERATING_REPORT", "REPORT_READY"):
            entry = stages.setdefault(st, {})
            entry.update({"status": "COMPLETED", "started_at": entry.get("started_at") or now, "finished_at": now, "duration_ms": 0})
        wf.stage = "REPORT_READY"
        wf.stage_states_json = json.dumps(stages)
        wf.updated_at = utcnow()
        bump_context_revision(db, wf.environment_id)


def reconcile_on_startup(rt) -> dict:
    """Reconcile all non-terminal workflows, resets, locks, and in-flight operation intents at backend startup."""
    env_id = rt.settings.environment_id
    resumed: list[str] = []
    auth_waits: list[str] = []
    timed_out: list[str] = []
    interrupted: list[str] = []
    cancelled: list[str] = []
    uncertain_ids: list[str] = []

    with session_scope() as db:
        # 1. Mark any pending external intents as UNCERTAIN — never retry automatically!
        pending_intents = db.scalars(
            select(OperationIntentRow).where(
                OperationIntentRow.environment_id == env_id,
                OperationIntentRow.status == "INTENT_PENDING",
            )
        ).all()
        for intent in pending_intents:
            intent.status = "UNCERTAIN"
            intent.updated_at = utcnow()
            uncertain_ids.append(intent.id)

        # 2. Drop orphaned short-lived mutation locks left by crashed worker
        stale_lock = db.get(LabMutationLockRow, env_id)
        if stale_lock is not None:
            db.delete(stale_lock)

        if uncertain_ids:
            now = utcnow()
            rec = db.get(LabRecoveryRow, env_id)
            if rec is None:
                db.add(LabRecoveryRow(
                    environment_id=env_id,
                    required=True,
                    reason="Backend restarted while an external mutation was in flight; run Lab Reset after inspecting state.",
                    failed_operation="startup_reconciliation",
                    uncertain_intent_ids_json=json.dumps(sorted(uncertain_ids)),
                    updated_at=now,
                ))
            else:
                existing_u = json.loads(rec.uncertain_intent_ids_json or "[]")
                rec.required = True
                rec.uncertain_intent_ids_json = json.dumps(sorted(set(existing_u) | set(uncertain_ids)))
                rec.updated_at = now

        # 3. Reconcile ALL non-terminal ScenarioWorkflowRow states
        active_wfs = db.scalars(
            select(ScenarioWorkflowRow).where(
                ScenarioWorkflowRow.environment_id == env_id,
                ScenarioWorkflowRow.status.in_(ACTIVE_WORKFLOW_STATUSES),
            )
        ).all()
        for wf in active_wfs:
            stages = json.loads(wf.stage_states_json or "{}")
            has_uncertain_for_wf = any(i.owner_id == wf.id for i in pending_intents)
            if wf.status == "CANCEL_REQUESTED" or wf.cancel_requested:
                wf.status = "CANCELLED"
                wf.outcome = "CANCELLED"
                wf.error_code = wf.error_code or "cancelled_before_restart"
                wf.error_message = wf.error_message or "Workflow cancellation finalized during startup reconciliation."
                if wf.stage in stages and stages[wf.stage].get("status") in ("PENDING", "RUNNING"):
                    stages[wf.stage]["status"] = "CANCELLED"
                wf.stage_states_json = json.dumps(stages)
                wf.updated_at = utcnow()
                res = db.get(LabWorkflowReservationRow, env_id)
                if res and res.owner_id == wf.id:
                    db.delete(res)
                cancelled.append(wf.id)
                continue

            if has_uncertain_for_wf or wf.stage in MUTATING_WORKFLOW_STAGES:
                wf.status = "INTERRUPTED"
                wf.outcome = "INTERRUPTED"
                wf.recovery_required = True
                wf.error_code = "worker_interrupted"
                wf.error_message = "Backend stopped during external mutation stage; operation marked UNCERTAIN and recovery required."
                if wf.stage in stages and stages[wf.stage].get("status") in ("PENDING", "RUNNING"):
                    stages[wf.stage]["status"] = "FAILED"
                wf.stage_states_json = json.dumps(stages)
                wf.updated_at = utcnow()
                rec = db.get(LabRecoveryRow, env_id)
                if rec is None:
                    db.add(LabRecoveryRow(
                        environment_id=env_id,
                        required=True,
                        reason=wf.error_message,
                        failed_operation=f"workflow.{wf.stage}",
                        workflow_id=wf.id,
                        run_id=wf.run_id,
                        uncertain_intent_ids_json=json.dumps(uncertain_ids),
                        updated_at=utcnow(),
                    ))
                res = db.get(LabWorkflowReservationRow, env_id)
                if res and res.owner_id == wf.id:
                    db.delete(res)
                interrupted.append(wf.id)
                continue

            # Pause states check authorization deadline; keep reservation only while unexpired and re-arm watcher
            if wf.stage in ("WAITING_FOR_ACTIVATION_AUTHORIZATION", "WAITING_FOR_CONTAINMENT_AUTHORIZATION") and wf.status == "WAITING_FOR_AUTHORIZATION":
                if wf.authorization_deadline_at and _utc(wf.authorization_deadline_at) <= utcnow():
                    wf.status = "TIMED_OUT"
                    wf.outcome = "TIMED_OUT"
                    wf.error_code = "authorization_timed_out"
                    wf.error_message = "Authorization wait deadline elapsed while backend was stopped."
                    wf.recovery_required = bool(wf.run_id)
                    if wf.stage in stages and stages[wf.stage].get("status") in ("PENDING", "RUNNING"):
                        stages[wf.stage]["status"] = "FAILED"
                    wf.stage_states_json = json.dumps(stages)
                    wf.updated_at = utcnow()
                    res = db.get(LabWorkflowReservationRow, env_id)
                    if res and res.owner_id == wf.id:
                        db.delete(res)
                    timed_out.append(wf.id)
                    continue
                res = db.get(LabWorkflowReservationRow, env_id)
                token = next_fencing_token(db, env_id)
                wf.fencing_token = token
                if res is None:
                    db.add(LabWorkflowReservationRow(
                        environment_id=env_id, owner_kind="workflow", owner_id=wf.id,
                        scenario_id=wf.scenario_id, holder_id="auth-wait-restored", fencing_token=token, status="ACTIVE",
                    ))
                else:
                    res.fencing_token = token
                    res.heartbeat_at = utcnow()
                auth_waits.append(wf.id)
                continue

            # Safe read-only/wait stages (including WAITING_FOR_EVIDENCE) -> safe resumption when handler registered!
            if wf.stage in RESUMABLE_READ_STAGES and wf.stage != "VALIDATING_ENVIRONMENT" and _resume_handler is not None:
                token = next_fencing_token(db, env_id)
                wf.fencing_token = token
                res = db.get(LabWorkflowReservationRow, env_id)
                if res is None:
                    db.add(LabWorkflowReservationRow(
                        environment_id=env_id, owner_kind="workflow", owner_id=wf.id,
                        scenario_id=wf.scenario_id, holder_id="startup-resume", fencing_token=token, status="ACTIVE",
                    ))
                elif res.owner_id == wf.id:
                    res.fencing_token = token
                    res.holder_id = "startup-resume"
                    res.heartbeat_at = utcnow()
                wf.updated_at = utcnow()
                resumed.append(wf.id)
            else:
                wf.status = "INTERRUPTED"
                wf.outcome = "INTERRUPTED"
                wf.error_code = "worker_interrupted"
                wf.error_message = "Backend stopped during workflow execution; inspect state before restarting."
                wf.updated_at = utcnow()
                res = db.get(LabWorkflowReservationRow, env_id)
                if res and res.owner_id == wf.id:
                    db.delete(res)
                interrupted.append(wf.id)

        # 4. Reconcile non-terminal resets
        active_resets = db.scalars(
            select(LabResetRow).where(
                LabResetRow.environment_id == env_id,
                LabResetRow.status.in_(("PENDING", "RUNNING")),
            )
        ).all()
        for rst in active_resets:
            rst.status = "INTERRUPTED"
            rst.outcome = "RESET_INCOMPLETE"
            rst.updated_at = utcnow()
            rec = db.get(LabRecoveryRow, env_id)
            if rec is None:
                db.add(LabRecoveryRow(
                    environment_id=env_id,
                    required=True,
                    reason="Backend stopped during lab reset; run Lab Reset again to verify baseline.",
                    failed_operation="reset.interrupted",
                    reset_id=rst.id,
                    uncertain_intent_ids_json=json.dumps(uncertain_ids),
                    updated_at=utcnow(),
                ))
            res = db.get(LabWorkflowReservationRow, env_id)
            if res and res.owner_id == rst.id:
                db.delete(res)

        bump_context_revision(db, env_id)

    from . import report_service

    for wid in interrupted + cancelled + timed_out:
        finalize_report_stages(rt, wid)

    for wid in auth_waits:
        if _auth_wait_handler is not None:
            _auth_wait_handler(rt, wid)

    for wid in resumed:
        if _resume_handler is not None:
            _resume_handler(rt, wid)

    return {
        "resumed": resumed,
        "auth_waits": auth_waits,
        "timed_out": timed_out,
        "interrupted": interrupted,
        "cancelled": cancelled,
        "uncertain_intents": uncertain_ids,
    }
