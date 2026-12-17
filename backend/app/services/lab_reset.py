"""Allowlisted GCP Lab Reset through LabController ownership & OperationIntent journaling.

Reset restores the approved least-privilege GCP baseline (distinct from rollback).
Temporary impersonation tokens cannot be individually revoked by removing Token Creator;
if known unexpired tokens exist for a target service account, reset keeps (or applies)
service account disablement protection until tokens expire and reports
RESET_VERIFIED_WITH_TEMPORARY_PROTECTION instead of falsely re-enabling exposure.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select

from ..core.attack_analysis import analyze
from ..core.changes import (
    describe_op,
    environment_revision,
    restore_containment_deny_ops,
    restore_policy_ops,
    results_match_operations,
)
from ..core.dependencies import evaluate_services
from ..core.lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, utcnow
from ..core.safety import SafetyError, approval_expiry, validate_ops, validate_project
from ..core.threat_intelligence import sessions_from_incident
from ..core.twin import build_graph, session_node_id
from ..database import session_scope
from ..errors import ServiceError, bad_request
from ..models import IncidentRow
from ..schemas import ChangeOp, ResetRequest
from . import incident_service as inc
from .runtime import Runtime


def known_sessions(now=None, environment_id: str | None = None) -> list:
    """Short-lived impersonation token metadata from scenario runs still within lifetime (never raw secrets)."""
    now = now or utcnow()
    out, seen = [], set()
    with session_scope() as db:
        q = select(IncidentRow).where(IncidentRow.run_id.is_not(None))
        if environment_id:
            q = q.where(IncidentRow.environment_id == environment_id)
        for row in db.scalars(q).all():
            for s in sessions_from_incident(json.loads(row.evidence_json or "{}")):
                if s.id not in seen and s.active_at(now):
                    seen.add(s.id)
                    out.append(s)
    return out


def reset_ops(
    env,
    lab,
    reenable_service_accounts: bool,
    keep_disabled_sas: frozenset | set = frozenset(),
) -> list[ChangeOp]:
    """Build baseline restoration ChangeOps (read-modify-write IAM bindings + safe SA status)."""
    ops: list[ChangeOp] = []
    for target in ("project",) + tuple(sorted(REMEDIABLE_RESOURCES)) + tuple(sorted(REMEDIABLE_IDENTITIES)):
        ops += restore_policy_ops(env, lab, target)
    ops += restore_containment_deny_ops(env)
    for target in sorted(REMEDIABLE_IDENTITIES):
        ident = env.identity(target)
        if ident is None or ident.protected:
            continue
        if reenable_service_accounts and ident.disabled and target not in keep_disabled_sas:
            ops.append(
                ChangeOp(
                    op="set_service_account_enabled",
                    target=target,
                    target_type="service_account",
                    resource_name=ident.resource_name,
                    enabled=True,
                    description=f"Re-enable controlled service account {ident.email}",
                )
            )
    return ops


def session_exposure(env, sessions, now=None) -> list[dict]:
    now = now or utcnow()
    if not sessions:
        return []
    g = build_graph(env, sessions, now)
    out = []
    for s in sessions:
        res = analyze(g, [session_node_id(s)], now=now)
        out.append(
            {
                "session": s.id,
                "target_service_account": s.target_service_account,
                "source_identity": s.source_identity,
                "expires_at": s.expires_at.isoformat() if s.expires_at else None,
                "reachable_critical": res["reachable_critical"],
                "unknown_critical": res["unknown_critical"],
            }
        )
    return out


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def session_revision(sessions, now=None) -> str:
    now = now or utcnow()
    return _digest(
        sorted(
            (s.id, s.target_service_account, s.source_identity, s.expires_at.isoformat() if s.expires_at else None)
            for s in sessions
            if s.active_at(now)
        )
    )


def ops_digest(ops: list[ChangeOp]) -> str:
    return _digest([o.model_dump(mode="json") for o in ops])


def restoration_plan(
    env,
    lab,
    reenable_service_accounts: bool,
    sessions=None,
    now=None,
    cutoff: datetime | None = None,
) -> tuple[list[ChangeOp], list[str]]:
    """Plan GCP baseline restoration while preventing premature re-enablement of SAs with unexpired tokens."""
    now = now or utcnow()
    sessions = known_sessions(now, environment_id=env.environment_id) if sessions is None else sessions
    active_targets = {
        s.target_service_account
        for s in sessions
        if s.active_at(now) and env.identity(s.target_service_account) is not None
    }
    ops = reset_ops(env, lab, reenable_service_accounts, keep_disabled_sas=active_targets)
    notes: list[str] = []
    if active_targets:
        from ..core.changes import apply_ops

        after = apply_ops(env.model_copy(deep=True), ops)
        still_exposed = {x["target_service_account"] for x in session_exposure(after, sessions, now) if x["reachable_critical"] or x["unknown_critical"]}
        for target_sa_id in sorted(still_exposed):
            ident = after.identity(target_sa_id)
            if ident and not ident.disabled and target_sa_id in REMEDIABLE_IDENTITIES:
                ops.append(
                    ChangeOp(
                        op="set_service_account_enabled",
                        target=target_sa_id,
                        target_type="service_account",
                        resource_name=ident.resource_name,
                        enabled=False,
                        description=f"Keep/disable {ident.email} temporarily while short-lived impersonated tokens remain unexpired",
                    )
                )
        notes.append(
            f"Temporary protection retained on {', '.join(sorted(active_targets))} until known short-lived impersonation tokens expire."
        )
    return ops, notes


def freeze_plan(
    db,
    kind: str,
    reference: str,
    ops: list[ChangeOp],
    env,
    sessions,
    ttl: int,
    extra: dict | None = None,
    cutoff: datetime | None = None,
    project_id: str | None = None,
):
    token = inc.new_token()
    details = {
        "token": token,
        "revision": environment_revision(env),
        "session_revision": session_revision(sessions),
        "ops": [o.model_dump(mode="json") for o in ops],
        "op_digest": ops_digest(ops),
        "cutoff": cutoff.isoformat() if cutoff else None,
        "project_id": project_id or env.project_id,
        "expires_at": approval_expiry(ttl).isoformat(),
        **(extra or {}),
    }
    inc.record_operation(db, kind, reference, details, status="PENDING")
    return token, details


def load_frozen(kind: str, reference: str, token: str, env, sessions, expect: dict | None = None, approved_by: str | None = None):
    from ..core.safety import tokens_match
    from ..core.threat_intelligence import parse_time
    from ..models import OperationRow

    err = None
    with session_scope() as db:
        row = next(
            (
                r
                for r in db.scalars(
                    select(OperationRow)
                    .where(
                        OperationRow.environment_id == env.environment_id,
                        OperationRow.kind == kind,
                        OperationRow.reference == reference,
                        OperationRow.status == "PENDING",
                    )
                    .order_by(OperationRow.id.desc())
                ).all()
                if tokens_match(json.loads(r.details_json).get("token"), token)
            ),
            None,
        )
        if row is None:
            raise ServiceError(403, "invalid_approval", "operation token not found or already used")
        d = json.loads(row.details_json)
        ops = [ChangeOp(**o) for o in d.get("ops", [])]
        reasons = []
        if utcnow() > parse_time(d["expires_at"]):
            row.status = "EXPIRED"
            err = ServiceError(403, "approval_expired", "the approved preview expired; preview again")
        else:
            if d.get("revision") != environment_revision(env):
                reasons.append("environment changed")
            if d.get("session_revision") != session_revision(sessions):
                reasons.append("known temporary-credential context changed")
            for k, v in (expect or {}).items():
                if d.get(k) != v:
                    reasons.append(f"{k.replace('_', ' ')} changed")
            if "op_digest" in d and ops_digest(ops) != d["op_digest"]:
                reasons.append("stored operations failed integrity check")
            if reasons:
                row.status = "STALE"
                err = ServiceError(
                    409,
                    "stale_preview",
                    "approved preview no longer matches current lab: " + "; ".join(reasons) + ". Preview again.",
                    {"reasons": reasons},
                )
            else:
                row.status = "APPROVED"
                row.approved_by = approved_by
    if err:
        raise err
    return ops, d


def actual_verification(rt: Runtime, env_before, sessions, retries: int | None = None, backoff: float | None = None) -> dict:
    from ..core.verification import run_probe, service_probes

    fixture = rt.settings.is_fixture
    retries = (0 if fixture else rt.settings.verification_retries) if retries is None else retries
    backoff = (0 if fixture else rt.settings.verification_backoff_seconds) if backoff is None else backoff

    svc_specs, sess_specs = service_probes(), _session_probe_specs(env_before, sessions)
    with session_scope() as db:
        window_id = inc.open_verification_window(db, "lab-reset", svc_specs + sess_specs)
    try:
        services = [run_probe(rt.adapter, spec, retries, backoff) for spec in svc_specs]
        session_checks = []
        for spec in sess_specs:
            try:
                session_checks.append(run_probe(rt.adapter, spec, retries, backoff, settle_on="contained"))
            except Exception as exc:  # noqa: BLE001
                session_checks.append({"label": spec["label"], "status": "UNKNOWN", "outcome": "UNKNOWN", "detail": str(exc)})

        def agg(items):
            if not items:
                return "NOT_APPLICABLE"
            st = {i["status"] for i in items}
            return "FAIL" if "FAIL" in st else ("UNKNOWN" if "UNKNOWN" in st else "PASS")

        return {
            "method": "simulated probes (fixture)" if fixture else "live GCP probes via controlled identities",
            "services": services,
            "service_status": agg(services),
            "sessions": session_checks,
            "session_status": agg(session_checks),
        }
    finally:
        inc._close_operation_window(window_id)


def _session_probe_specs(env_before, sessions) -> list[dict]:
    specs = []
    for x in session_exposure(env_before, sessions):
        sess = next((s for s in sessions if s.id == x["session"]), None)
        for target in x["reachable_critical"]:
            specs.append(
                {
                    "principal": None,
                    "session": sess,
                    "start": f"session:{x['session']}",
                    "target": target,
                    "resource": target,
                    "kind": "impersonation_token_use",
                    "collection": "customers",
                    "customer_id": "CUST001",
                    "expect": "contained",
                    "label": f"{x['target_service_account']} token -> {target}",
                }
            )
    return specs


def verify_reset(
    env,
    lab,
    reenable_service_accounts: bool,
    sessions,
    now=None,
    actual: dict | None = None,
    fixture: bool = True,
) -> dict:
    now = now or utcnow()
    active_targets = {s.target_service_account for s in sessions if s.active_at(now) and env.identity(s.target_service_account) is not None}
    # A credential can expire after the restoration plan was frozen. Keep an
    # already-disabled target protected for this verification, rather than
    # reporting a failed restore solely because expiry crossed the boundary.
    protected_targets = active_targets | {
        s.target_service_account for s in sessions
        if env.identity(s.target_service_account) is not None and env.identity(s.target_service_account).disabled
    }
    remaining = reset_ops(env, lab, reenable_service_accounts, keep_disabled_sas=protected_targets)
    exposure = session_exposure(env, sessions, now)
    services = evaluate_services(env)

    config = "PASS" if not remaining else "FAIL"
    contained = (
        "PASS"
        if all(not x["reachable_critical"] and not x["unknown_critical"] for x in exposure)
        else ("FAIL" if any(x["reachable_critical"] for x in exposure) else "UNKNOWN")
    )
    svc = "PASS" if all(s["status"] == "PASS" for s in services) else ("UNKNOWN" if any(s["status"] == "UNKNOWN" for s in services) else "FAIL")
    warnings = [
        f"Temporary credential {x['session']} ({x['target_service_account']}, issued to {x['source_identity']}) can still reach {', '.join(x['reachable_critical'] or x['unknown_critical'])}"
        for x in exposure
        if x["reachable_critical"] or x["unknown_critical"]
    ]
    temporary_protection = bool(
        protected_targets and any(env.identity(sa) and env.identity(sa).disabled for sa in protected_targets)
    )
    if temporary_protection:
        warnings.append(
            f"Temporary SA disablement retained on {', '.join(sorted(protected_targets))}; re-enable only after verifying credential expiry."
        )
    contained = contained if sessions else "NOT_APPLICABLE"
    model_ok = config == "PASS" and contained in ("PASS", "NOT_APPLICABLE") and svc == "PASS"
    if actual is None:
        actual_status, actual_avail = "UNKNOWN", "UNKNOWN"
        level = "model only — actual verification unavailable"
    else:
        actual_avail = actual["service_status"]
        actual_status = actual["session_status"]
        level = actual["method"]
    actual_ok = actual is not None and actual_avail == "PASS" and actual_status in ("PASS", "NOT_APPLICABLE")
    uncertainty = env.authorization_uncertainty()
    guardrails_known = env.guardrail_visibility in ("complete", "standalone_no_org") and not uncertainty
    if actual is not None and actual_avail == "FAIL":
        warnings.append("Live check: a legitimate service failed verification.")
    if actual is not None and actual_status == "FAIL":
        warnings.append("Live check: an already-issued impersonation token can still access protected data.")
    if actual is None or "UNKNOWN" in (actual_avail, actual_status):
        warnings.append("Actual verification unavailable or inconclusive.")
    if not guardrails_known:
        warnings.append("IAM guardrail visibility incomplete; baseline cannot be confirmed verified.")

    return {
        "configuration_restored": config,
        "known_sessions_contained": contained,
        "modelled_containment": contained,
        "legitimate_services_verified": svc if actual is None else actual_avail,
        "modelled_services": svc,
        "actual_service_availability": actual_avail,
        "actual_session_containment": actual_status,
        "actual_verification": actual,
        "verification_level": level,
        "model_verified": model_ok,
        "baseline_verified": model_ok and actual_ok and guardrails_known,
        "temporary_protection": temporary_protection,
        "guardrail_status": "PASS" if guardrails_known else "UNKNOWN",
        "authorization_uncertainty": uncertainty,
        "residual_differences": [describe_op(o, env) for o in remaining],
        "known_sessions": exposure,
        "warnings": warnings,
        "session_check_method": "short-lived token lifetime & target SA status check (raw tokens never persisted)",
    }


def preview(rt: Runtime, reenable_service_accounts: bool = True) -> dict:
    from . import lab_controller

    env_id = rt.settings.environment_id
    env = rt.environment(fresh=True)
    sessions = known_sessions(environment_id=env_id)
    cutoff = utcnow()
    ops, notes = restoration_plan(env, rt.lab, reenable_service_accounts, sessions, cutoff=cutoff)
    revision = environment_revision(env)
    active = _active_run_summary(env_id)
    with session_scope() as db:
        token, frozen = freeze_plan(
            db,
            "reset_preview",
            "lab",
            ops,
            env,
            sessions,
            rt.settings.approval_ttl_seconds,
            {"reenable_service_accounts": reenable_service_accounts, "active_run": active["run_id"] if active else None},
            cutoff=cutoff,
            project_id=rt.lab.project_id,
        )
        ctx = lab_controller.get_context(rt)
    return {
        "provider": "gcp",
        "mode": rt.settings.mode,
        "mode_label": rt.settings.mode_label,
        "environment_id": env_id,
        "operations": [describe_op(o, env) for o in ops],
        "operation_token": token,
        "environment_revision": revision,
        "already_baseline": not ops,
        "zero_op_verify_note": (
            "Configuration matches approved baseline; executing reset still runs verification, archival, and authorization invalidation."
            if not ops
            else None
        ),
        "op_digest": frozen["op_digest"],
        "session_revision": frozen["session_revision"],
        "expires_at": frozen["expires_at"],
        "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
        "dry_run_blocked": (not rt.settings.is_fixture and rt.settings.dry_run),
        "known_sessions": session_exposure(env, sessions),
        "notes": notes,
        "terraform_hint": None if rt.settings.is_fixture else "Run `terraform plan` in terraform/ to confirm stable infrastructure matches.",
        "preserves": "Historical incidents, audit events, simulations, and immutable reports are preserved.",
        "active_run": active,
        "active_workflow": ctx.get("active_workflow"),
        "requires_workflow_coordination": bool(ctx.get("reservation") and (ctx["reservation"] or {}).get("owner_kind") == "workflow"),
        "lab_health": ctx.get("lab_health"),
        "recovery": ctx.get("recovery"),
        "never_runs": "terraform destroy is never executed during Lab Reset.",
    }


def _active_run_summary(env_id: str | None = None) -> dict | None:
    from . import scenario_workspace

    with session_scope() as db:
        row = scenario_workspace._active_row(db, env_id)
        return scenario_workspace.run_dict(row) if row else None


def apply_restoration(
    rt: Runtime,
    env,
    ops: list[ChangeOp],
    approved_by: str | None,
    dry: bool,
    automatic: str | None = None,
    *,
    owner_kind: str | None = None,
    owner_id: str | None = None,
    fencing_token: int = 0,
) -> list[dict]:
    try:
        if not rt.settings.is_fixture:
            validate_project(rt.adapter)
        validate_ops(ops, env, rt.lab, "reset")
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
    if ops and not dry and owner_kind and owner_id and fencing_token:
        from . import lab_controller

        results = []
        digest = ops_digest(ops)
        for idx, op in enumerate(ops):
            intent_id = lab_controller.begin_operation_intent(
                rt.settings.environment_id, owner_kind, owner_id, None, fencing_token, digest, idx, op.model_dump(mode="json")
            )
            try:
                res = rt.adapter.apply_changes([op], dry_run=False)
                item = res[0] if res else {"op": op.op, "target": op.target, "status": "failed"}
                results.append(item)
                lab_controller.finish_operation_intent(intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item)
                if item.get("status") != "applied":
                    break
            except Exception as exc:  # noqa: BLE001
                lab_controller.finish_operation_intent(intent_id, "UNCERTAIN", {"error": str(exc)[:300]})
                raise
    else:
        results = rt.adapter.apply_changes(ops, dry_run=dry) if ops else []
    with session_scope() as db:
        details = {
            "results": results,
            "match": [] if dry else inc.ops_match_entries(ops),
            "dry_run": dry,
            "window_start": (utcnow().replace(microsecond=0) - timedelta(minutes=1)).isoformat(),
            "window_end": (utcnow() + timedelta(minutes=30)).isoformat(),
        }
        if automatic:
            details["automatic"] = automatic
        if not dry:
            details["boundary"] = {"id": f"reset-{uuid.uuid4().hex[:8]}", "at": utcnow().replace(microsecond=0).isoformat()}
        inc.record_operation(db, "reset", "lab", details, approved_by=approved_by)
    return results


def _serialize_reset(row) -> dict:
    details = json.loads(row.details_json or "{}")
    return {
        "reset_id": row.id,
        "environment_id": row.environment_id,
        "stage": row.stage,
        "stage_states": json.loads(row.stage_states_json or "{}"),
        "reset_status": row.status,
        "outcome": row.outcome,
        "configuration_restored": row.configuration_restored,
        "known_sessions_contained": row.known_sessions_contained,
        "legitimate_services_verified": row.legitimate_services_verified,
        "baseline_verified": row.baseline_verified,
        "archived_run_id": row.archived_run_id,
        "coordinated_workflow_id": row.coordinated_workflow_id,
        "created_at": row.created_at.isoformat(),
        "updated_at": row.updated_at.isoformat(),
        **details,
    }


def get_reset(rt: Runtime, reset_id: str) -> dict:
    from ..errors import not_found
    from ..models import LabResetRow

    with session_scope() as db:
        row = db.get(LabResetRow, reset_id)
        if row is None or row.environment_id != rt.settings.environment_id:
            raise not_found(f"reset {reset_id}")
        return _serialize_reset(row)


def _advance_reset_stage(env_id: str, reset_id: str, next_stage: str, *, status: str | None = None, outcome: str | None = None, **fields) -> None:
    from ..models import LabResetRow
    from . import lab_controller

    now = utcnow()
    now_iso = now.isoformat()
    with session_scope() as db:
        row = db.get(LabResetRow, reset_id)
        if row is None:
            return
        stages = json.loads(row.stage_states_json or "{}")
        if row.stage != next_stage and row.stage in stages:
            prev = stages[row.stage]
            if prev.get("status") in ("PENDING", "RUNNING"):
                prev["status"] = "COMPLETED"
                prev["finished_at"] = now_iso
        cur = stages.setdefault(next_stage, {"status": "RUNNING", "started_at": now_iso, "finished_at": None})
        cur["status"] = "COMPLETED" if next_stage == "FINALIZING" and status in ("COMPLETED", "FAILED") else "RUNNING"
        cur["started_at"] = cur.get("started_at") or now_iso
        if cur["status"] == "COMPLETED":
            cur["finished_at"] = now_iso
        row.stage = next_stage
        row.stage_states_json = json.dumps(stages, default=str)
        if status:
            row.status = status
        if outcome:
            row.outcome = outcome
        for k in (
            "configuration_restored",
            "known_sessions_contained",
            "legitimate_services_verified",
            "baseline_verified",
            "archived_run_id",
            "coordinated_workflow_id",
        ):
            if k in fields:
                setattr(row, k, fields.pop(k))
        if fields:
            det = json.loads(row.details_json or "{}")
            det.update(fields)
            row.details_json = json.dumps(det, default=str)
        row.updated_at = now
        lab_controller.bump_context_revision(db, env_id)


def execute(rt: Runtime, req: ResetRequest, *, operator_ctx=None) -> dict:
    from ..models import LabRecoveryRow, LabResetRow, OperationIntentRow, WorkflowAuthorizationRow, WorkflowPreviewRow
    from . import lab_controller, scenario_workspace
    from .workflow_models import initial_reset_stage_states

    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement is required to reset the lab")
    env_id = rt.settings.environment_id
    if not rt.settings.is_fixture and rt.settings.dry_run:
        raise ServiceError(
            409,
            "dry_run_blocked",
            "AEGIS_DRY_RUN=true fails closed in Live GCP mode; set AEGIS_DRY_RUN=false before resetting real GCP resources.",
        )

    idem_key = req.idempotency_key or f"reset-{secrets.token_hex(12)}"
    digest_payload = {
        "env_id": env_id,
        "mode": rt.settings.mode,
        "reenable_service_accounts": req.reenable_service_accounts,
        "coordinate_active_workflow": req.coordinate_active_workflow,
        "approved_by": req.approved_by,
        "operation_token_present": bool(req.operation_token),
    }

    with session_scope() as db:
        cached = lab_controller.reserve_idempotent(db, env_id, "lab_reset", idem_key, digest_payload)
        if cached is not None:
            return cached

    reset_id = f"rst-{secrets.token_hex(12)}"
    coordinated_wf_id = None
    if req.coordinate_active_workflow:
        fencing_token, coordinated_wf_id = lab_controller.coordinate_workflow_for_reset(rt, reset_id)
    else:
        with session_scope() as db:
            fencing_token = lab_controller.acquire_workflow_reservation(db, env_id, "reset", reset_id, holder_id="lab-reset")

    try:
        with session_scope() as db:
            stages = initial_reset_stage_states()
            now_iso = utcnow().isoformat()
            stages["PREVIEW"].update({"status": "COMPLETED", "started_at": now_iso, "finished_at": now_iso})
            stages["ACQUIRING_OWNERSHIP"].update({"status": "COMPLETED", "started_at": now_iso, "finished_at": now_iso})
            stages["AUTHORIZATION"].update({"status": "RUNNING", "started_at": now_iso})
            db.add(
                LabResetRow(
                    id=reset_id,
                    environment_id=env_id,
                    idempotency_key=idem_key,
                    request_digest=lab_controller.request_digest(digest_payload),
                    stage="AUTHORIZATION",
                    stage_states_json=json.dumps(stages),
                    status="RUNNING",
                    coordinated_workflow_id=coordinated_wf_id,
                    fencing_token=fencing_token,
                    created_at=utcnow(),
                    updated_at=utcnow(),
                )
            )
            lab_controller.bump_context_revision(db, env_id)

        if coordinated_wf_id:
            lab_controller.finalize_report_stages(rt, coordinated_wf_id)

        env = rt.environment(fresh=True)
        sessions = known_sessions(environment_id=env_id)
        active = _active_run_summary(env_id)

        if req.operation_token:
            ops, frozen = load_frozen(
                "reset_preview",
                "lab",
                req.operation_token,
                env,
                sessions,
                {"active_run": active["run_id"] if active else None, "project_id": rt.lab.project_id},
                req.approved_by,
            )
            reenable = bool(frozen.get("reenable_service_accounts"))
            if req.reenable_service_accounts != reenable:
                raise ServiceError(409, "preview_mismatch", "reenable_service_accounts differs from approved preview; preview again")
            op_digest = frozen["op_digest"]
        else:
            reenable = req.reenable_service_accounts
            ops, _notes = restoration_plan(env, rt.lab, reenable, sessions, cutoff=utcnow())
            op_digest = ops_digest(ops)

        _advance_reset_stage(env_id, reset_id, "RESTORING")
        with lab_controller.short_mutation_lock(rt, "reset", reset_id, "restoring", fencing_token=fencing_token):
            results = apply_restoration(
                rt, env, ops, req.approved_by, dry=False, owner_kind="reset", owner_id=reset_id, fencing_token=fencing_token
            )

        _advance_reset_stage(
            env_id, reset_id, "REDISCOVERING", configuration_restored=bool(results_match_operations(ops, results) if ops else True)
        )
        try:
            after = rt.environment(fresh=True)
            actual = actual_verification(rt, env, sessions)
        except Exception as exc:  # noqa: BLE001
            scenario_workspace.mark_recovery("reset", f"post-restoration discovery/verification failed: {type(exc).__name__}: {exc}", env_id)
            out_inc = {
                "reset_id": reset_id,
                "status": "INCOMPLETE",
                "reset_status": "FAILED",
                "outcome": "RESET_INCOMPLETE",
                "results": results,
                "baseline_verified": False,
                "configuration_restored": "UNKNOWN",
                "known_sessions_contained": "UNKNOWN",
                "legitimate_services_verified": "UNKNOWN",
                "residual_differences": [],
                "remaining_differences": [],
                "warnings": [f"Restoration ran but could not be verified: {exc}"],
                "archived_run": None,
                "active_scenario_cleared": False,
                "op_digest": op_digest,
                "coordinated_workflow_id": coordinated_wf_id,
            }
            _advance_reset_stage(
                env_id, reset_id, "FINALIZING", status="FAILED", outcome="RESET_INCOMPLETE", baseline_verified=False, warnings=out_inc["warnings"], op_digest=op_digest
            )
            with session_scope() as db:
                lab_controller.save_idempotent(db, env_id, "lab_reset", idem_key, digest_payload, reset_id, out_inc, status_code=200)
            return out_inc

        _advance_reset_stage(env_id, reset_id, "VERIFYING_CONFIGURATION")
        _advance_reset_stage(env_id, reset_id, "VERIFYING_SESSIONS")
        _advance_reset_stage(env_id, reset_id, "VERIFYING_SERVICES")

        check = verify_reset(after, rt.lab, reenable, sessions, actual=actual, fixture=rt.settings.is_fixture)
        results_complete = results_match_operations(ops, results)
        if not results_complete:
            check["warnings"].insert(0, "Restoration results are incomplete or did not match approved operations.")
            check["baseline_verified"] = False

        ok = bool(check["baseline_verified"] and results_complete)
        restored_unverified = bool(
            not ok
            and results_complete
            and check["model_verified"]
            and "FAIL" not in (check["actual_service_availability"], check["actual_session_containment"])
        )
        temp_prot = bool(ok and check.get("temporary_protection"))

        _advance_reset_stage(env_id, reset_id, "ARCHIVING")
        archived = None
        if ok:
            archived = scenario_workspace.on_reset(
                rt,
                after,
                True,
                archive_run=True,
                reason="lab reset (verified baseline with temporary protection)" if temp_prot else "lab reset (verified baseline)",
            )
        elif restored_unverified:
            archived = scenario_workspace.on_reset(
                rt, after, False, archive_run=True, reason="lab reset (configuration restored; verification incomplete)"
            )
            lab_controller.mark_recovery_required(
                env_id,
                reason="Reset restored configuration, but live baseline verification could not be confirmed.",
                failed_operation="reset.verify",
                reset_id=reset_id,
                run_id=(archived or {}).get("archived_run"),
            )
        else:
            scenario_workspace.mark_recovery(
                "reset", "reset incomplete: " + "; ".join(check["warnings"][:2] or ["residual differences"]), env_id
            )

        _advance_reset_stage(env_id, reset_id, "INVALIDATING_AUTHORIZATIONS")
        with session_scope() as db:
            now = utcnow()
            for auth in db.scalars(
                select(WorkflowAuthorizationRow).where(
                    WorkflowAuthorizationRow.environment_id == env_id,
                    WorkflowAuthorizationRow.status == "ACTIVE",
                )
            ).all():
                auth.status = "INVALIDATED"
            for prv in db.scalars(
                select(WorkflowPreviewRow).where(
                    WorkflowPreviewRow.environment_id == env_id,
                    WorkflowPreviewRow.expires_at > now,
                )
            ).all():
                prv.expires_at = now
            if ok:
                lab_controller.set_baseline_state(
                    db,
                    env_id,
                    verified=True,
                    status="BASELINE_WITH_TEMPORARY_PROTECTION" if temp_prot else "BASELINE_VERIFIED",
                    baseline_revision=environment_revision(after),
                    temporary_protection=temp_prot,
                    details={"reset_id": reset_id, "temporary_protection": temp_prot},
                )
                rec = db.get(LabRecoveryRow, env_id)
                if rec is not None:
                    rec.required = False
                    rec.reason = f"Cleared by verified Lab Reset ({reset_id})"
                    rec.reset_id = reset_id
                    rec.uncertain_intent_ids_json = "[]"
                    rec.updated_at = now
                for ui in db.scalars(
                    select(OperationIntentRow).where(
                        OperationIntentRow.environment_id == env_id,
                        OperationIntentRow.status == "UNCERTAIN",
                    )
                ).all():
                    ui.status = "RECONCILED"
                    ui.updated_at = now
            else:
                lab_controller.set_baseline_state(
                    db,
                    env_id,
                    verified=False,
                    status="BASELINE_UNVERIFIED",
                    temporary_protection=temp_prot,
                    details={"reset_id": reset_id, "warnings": check["warnings"]},
                )

        if ok:
            status = "SUCCEEDED"
            outcome = "RESET_VERIFIED_WITH_TEMPORARY_PROTECTION" if temp_prot else "RESET_VERIFIED"
        elif restored_unverified:
            status = "RESTORED_UNVERIFIED"
            outcome = "RESTORED_UNVERIFIED"
        else:
            status = "INCOMPLETE"
            outcome = "RESET_INCOMPLETE"

        final_payload = {
            "reset_id": reset_id,
            "environment_id": env_id,
            "status": status,
            "reset_status": "COMPLETED" if ok else "FAILED",
            "outcome": outcome,
            "results": results,
            **check,
            "notes": [],
            "remaining_differences": check["residual_differences"],
            "archived_run": archived,
            "active_scenario_cleared": bool(archived),
            "coordinated_workflow_id": coordinated_wf_id,
            "environment_revision": environment_revision(after),
            "op_digest": op_digest,
        }
        _advance_reset_stage(
            env_id,
            reset_id,
            "FINALIZING",
            status=("COMPLETED" if ok else "FAILED"),
            outcome=outcome,
            configuration_restored=bool(results_complete and check["configuration_restored"] == "PASS"),
            known_sessions_contained=(None if check["known_sessions_contained"] == "NOT_APPLICABLE" else check["known_sessions_contained"] == "PASS"),
            legitimate_services_verified=(check["legitimate_services_verified"] == "PASS"),
            baseline_verified=ok,
            archived_run_id=(archived or {}).get("archived_run"),
            active_sessions_protected=temp_prot,
            warnings=check["warnings"],
            op_digest=op_digest,
        )
        with session_scope() as db:
            lab_controller.save_idempotent(db, env_id, "lab_reset", idem_key, digest_payload, reset_id, final_payload, status_code=200)
        return final_payload
    finally:
        with session_scope() as db:
            lab_controller.release_workflow_reservation(db, env_id, reset_id, fencing_token=fencing_token)
