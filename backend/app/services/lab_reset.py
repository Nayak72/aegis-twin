"""Allowlisted lab reset.

Reset is separate from rollback and is reported as distinct, verifiable conditions:

* configuration_restored        - approved baseline policies; scenario/containment policies removed
* known_sessions_contained      - controlled role sessions issued during scenarios can no longer reach critical assets
* legitimate_services_verified  - the dependency model says every legitimate service works
* baseline_verified             - all of the above

Deleting a local session reference does NOT revoke AWS-issued temporary credentials. Known sessions that are still valid
keep (or receive) the existing revoke-older-sessions containment deny on their role until they expire; reset only
reports success when that containment is verified.
"""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta

from sqlalchemy import select

from ..core.attack_analysis import analyze
from ..core.changes import deny_policy, describe_op, environment_revision, results_match_operations, restore_policy_ops, restore_resource_policy_ops, \
    revoke_sessions_statement
from ..core.dependencies import evaluate_services
from ..core.lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, containment_prefix, utcnow
from ..core.safety import SafetyError, approval_expiry, validate_account, validate_ops
from ..core.threat_intelligence import sessions_from_incident
from ..core.twin import build_graph, session_node_id
from ..database import session_scope
from ..errors import ServiceError, bad_request
from ..models import IncidentRow
from ..schemas import ChangeOp, ResetRequest
from . import incident_service as inc
from .runtime import Runtime

SESSION_CONTAINMENT_SUFFIX = "revoke-known-sessions"


def known_sessions(now=None, environment_id: str | None = None) -> list:
    """Controlled role sessions recorded in scenario evidence that are still valid now (metadata only, never secrets)."""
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


def reset_ops(env, lab, reactivate_keys: bool, keep_containment_for: frozenset | set = frozenset()) -> list[ChangeOp]:
    ops: list[ChangeOp] = []
    for target in sorted(REMEDIABLE_IDENTITIES):
        ops += restore_policy_ops(env, lab, target, keep_containment=target in keep_containment_for)
        ident = env.identity(target)
        if reactivate_keys and ident is not None:
            for k in ident.access_keys:
                if k.designated and k.status != "Active":
                    ops.append(ChangeOp(op="set_access_key_status", target=target, access_key_id=k.access_key_id, status="Active",
                                        description="Re-activate designated controlled lab key (explicitly approved)"))
    for bucket in sorted(REMEDIABLE_RESOURCES):
        ops += restore_resource_policy_ops(env, lab, bucket)
    return ops


def session_exposure(env, sessions, now=None) -> list[dict]:
    """Critical assets each known session can still reach in `env` (model-based)."""
    now = now or utcnow()
    if not sessions:
        return []
    g = build_graph(env, sessions, now)
    out = []
    for s in sessions:
        res = analyze(g, [session_node_id(s)], now=now)
        out.append({"session": s.id, "role": s.role_id, "issued_to": s.issued_to,
                    "expires_at": s.expires_at.isoformat() if s.expires_at else None,
                    "reachable_critical": res["reachable_critical"], "unknown_critical": res["unknown_critical"]})
    return out


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def session_revision(sessions, now=None) -> str:
    """Material known-session context: which controlled sessions exist and when they expire (never credentials)."""
    now = now or utcnow()
    return _digest(sorted((s.id, s.role_id, s.issued_to, s.expires_at.isoformat() if s.expires_at else None)
                          for s in sessions if s.active_at(now)))


def ops_digest(ops: list[ChangeOp]) -> str:
    return _digest([o.model_dump(mode="json") for o in ops])


def restoration_plan(env, lab, reactivate_keys: bool, sessions=None, now=None, cutoff: datetime | None = None) -> tuple[list[ChangeOp], list[str]]:
    """Baseline restoration that keeps known valid sessions contained: roles with live controlled sessions keep their
    containment deny, and receive the revoke-older-sessions deny if they have none.

    `cutoff` is the session-restriction timestamp. It is fixed when a plan is previewed and stored with it, so the
    approved policy documents (and their digest) never change with wall-clock time between preview and execution."""
    now = now or utcnow()
    cutoff = cutoff or now
    sessions = known_sessions(now) if sessions is None else sessions
    roles = {s.role_id for s in sessions if s.active_at(now) and env.identity(s.role_id) is not None}
    ops = reset_ops(env, lab, reactivate_keys, keep_containment_for=roles)
    notes = []
    if roles:
        after = env.model_copy(deep=True)
        from ..core.changes import apply_ops

        after = apply_ops(after, ops)
        dangerous = {x["role"] for x in session_exposure(after, sessions, now) if x["reachable_critical"] or x["unknown_critical"]}
        prefix = containment_prefix()
        for role in sorted(dangerous):
            ops.append(ChangeOp(op="put_inline_policy", target=role, policy_name=f"{prefix}{SESSION_CONTAINMENT_SUFFIX}",
                                document=deny_policy([revoke_sessions_statement(cutoff)]),
                                description="Contain known controlled role sessions until they expire (revoke-older-sessions deny)"))
        notes.append(f"Containment retained/applied on {', '.join(sorted(roles))} while known controlled sessions remain valid.")
    return ops, notes


def freeze_plan(db, kind: str, reference: str, ops: list[ChangeOp], env, sessions, ttl: int, extra: dict | None = None,
                cutoff: datetime | None = None, account: str | None = None):
    """Store the exact operations an approval covers, with everything their validity depends on. Returns the token."""
    token = inc.new_token()
    details = {"token": token, "revision": environment_revision(env), "session_revision": session_revision(sessions),
               "ops": [o.model_dump(mode="json") for o in ops], "op_digest": ops_digest(ops),
               "cutoff": cutoff.isoformat() if cutoff else None, "account": account,
               "expires_at": approval_expiry(ttl).isoformat(), **(extra or {})}
    inc.record_operation(db, kind, reference, details, status="PENDING")
    return token, details


def load_frozen(kind: str, reference: str, token: str, env, sessions, expect: dict | None = None, approved_by: str | None = None):
    """Validate a stored plan against the current state and return its exact operations.

    Rejections are persisted (EXPIRED / STALE) before raising. The operations returned are the stored ones - never
    regenerated - and their digest is re-checked for integrity."""
    from ..core.threat_intelligence import parse_time
    from ..core.safety import tokens_match
    from ..models import OperationRow

    err = None
    with session_scope() as db:
        row = next(
            (
                r
                for r in db.scalars(
                    select(OperationRow)
                    .where(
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
                reasons.append("known role-session context changed (the approved session restriction may be insufficient)")
            for k, v in (expect or {}).items():
                if d.get(k) != v:
                    reasons.append(f"{k.replace('_', ' ')} changed")
            if "op_digest" in d and ops_digest(ops) != d["op_digest"]:
                reasons.append("stored operations failed their integrity check")
            if reasons:
                row.status = "STALE"
                err = ServiceError(409, "stale_preview", "the approved preview no longer matches the lab: " + "; ".join(reasons)
                                   + ". Preview again.", {"reasons": reasons})
            else:
                row.status = "APPROVED"
                row.approved_by = approved_by
    if err:
        raise err
    return ops, d


def actual_verification(rt: Runtime, env_before, sessions, retries: int | None = None, backoff: float | None = None) -> dict:
    """Live checks through the designated controlled identities only (never administrator credentials).

    Fixture mode: deterministic simulated probes (permission engine). AWS: real calls with bounded retries; missing
    test credentials or network failures are UNKNOWN, never a pass."""
    from ..core.verification import run_probe, service_probes

    fixture = rt.settings.is_fixture
    retries = (0 if fixture else rt.settings.verification_retries) if retries is None else retries
    backoff = (0 if fixture else rt.settings.verification_backoff_seconds) if backoff is None else backoff
    from ..core.verification import service_probes

    svc_specs, sess_specs = service_probes(), _session_probe_specs(env_before, sessions)
    # The probes' own CloudTrail records (and their AccessDenied retries while IAM changes propagate) belong to a recorded
    # verification window matching exactly these probes: without it they were detected as an R06 request burst.
    with session_scope() as db:
        window_id = inc.open_verification_window(db, "lab-reset", svc_specs + sess_specs)
    try:
        return _actual_verification(rt, svc_specs, sess_specs, retries, backoff, fixture)
    finally:
        inc._close_operation_window(window_id)


def _session_probe_specs(env_before, sessions) -> list[dict]:
    specs = []
    for x in session_exposure(env_before, sessions):
        sess = next((s for s in sessions if s.id == x["session"]), None)
        for target in x["reachable_critical"]:
            res = env_before.resource(target)
            kind = {"S3_BUCKET": "s3_get", "DYNAMODB_TABLE": "ddb_get", "LAMBDA_FUNCTION": "invoke"}.get(res.type if res else "", "ddb_get")
            spec = {"principal": None, "session": sess, "start": f"session:{x['session']}", "target": target, "resource": target,
                    "kind": kind, "customer_id": "CUST001", "expect": "contained", "label": f"{x['role']} session -> {target}"}
            if kind == "s3_get":
                from ..core.lab_model import sample_data
                spec["key"] = sorted(sample_data()["sensitive_documents"])[0]
            specs.append(spec)
    return specs


def _actual_verification(rt: Runtime, svc_specs: list[dict], sess_specs: list[dict], retries: int, backoff: float, fixture: bool) -> dict:
    from ..core.verification import run_probe

    services = [run_probe(rt.adapter, spec, retries, backoff) for spec in svc_specs]
    session_checks = []
    for spec in sess_specs:
        try:
            session_checks.append(run_probe(rt.adapter, spec, retries, backoff, settle_on="contained"))
        except Exception as exc:  # noqa: BLE001 - an unavailable probe is UNKNOWN, never a pass
            session_checks.append({"label": spec["label"], "status": "UNKNOWN", "outcome": "UNEXPECTED_ERROR", "detail": str(exc)})

    def agg(items):
        if not items:
            return "NOT_APPLICABLE"
        st = {i["status"] for i in items}
        return "FAIL" if "FAIL" in st else ("UNKNOWN" if "UNKNOWN" in st else "PASS")
    return {"method": "simulated probes (fixture)" if fixture else "live AWS probes via designated lab identities",
            "services": services, "service_status": agg(services), "sessions": session_checks, "session_status": agg(session_checks)}


def verify_reset(env, lab, reactivate_keys: bool, sessions, now=None, actual: dict | None = None, fixture: bool = True) -> dict:
    now = now or utcnow()
    roles = {s.role_id for s in sessions if s.active_at(now)}
    remaining = reset_ops(env, lab, reactivate_keys, keep_containment_for=roles)
    exposure = session_exposure(env, sessions, now)
    services = evaluate_services(env)
    config = "PASS" if not remaining else "FAIL"
    contained = "PASS" if all(not x["reachable_critical"] and not x["unknown_critical"] for x in exposure) else (
        "FAIL" if any(x["reachable_critical"] for x in exposure) else "UNKNOWN")
    svc = "PASS" if all(s["status"] == "PASS" for s in services) else ("UNKNOWN" if any(s["status"] == "UNKNOWN" for s in services) else "FAIL")
    warnings = [f"Session {x['session']} ({x['role']}, issued to {x['issued_to']}) can still reach {', '.join(x['reachable_critical'] or x['unknown_critical'])}"
                for x in exposure if x["reachable_critical"] or x["unknown_critical"]]
    if roles:
        warnings.append("Known controlled sessions remain valid until expiry; their containment deny is intentionally retained.")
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
    guardrails_known = env.guardrail_visibility in ("complete", "not_in_organization") and not uncertainty
    if actual is not None and actual_avail == "FAIL":
        warnings.append("Live check: a legitimate service is not working through its designated identity.")
    if actual is not None and actual_status == "FAIL":
        warnings.append("Live check: a known controlled session can still perform its previously dangerous access.")
    if actual is None or "UNKNOWN" in (actual_avail, actual_status):
        warnings.append("Actual verification is unavailable or inconclusive; only the model verifies this baseline.")
    if not guardrails_known:
        warnings.append("Authorization guardrails are not fully known; the baseline cannot be reported as verified.")
    return {"configuration_restored": config, "known_sessions_contained": contained,
            "modelled_containment": contained, "legitimate_services_verified": svc if actual is None else actual_avail,
            "modelled_services": svc, "actual_service_availability": actual_avail, "actual_session_containment": actual_status,
            "actual_verification": actual, "verification_level": level,
            "model_verified": model_ok, "baseline_verified": model_ok and actual_ok and guardrails_known,
            "guardrail_status": "PASS" if guardrails_known else "UNKNOWN", "authorization_uncertainty": uncertainty,
            "residual_differences": [describe_op(o, env) for o in remaining], "known_sessions": exposure, "warnings": warnings,
            "session_check_method": "model (permission engine) — AWS-issued credentials are not revoked by deleting local references"}


def preview(rt: Runtime, reactivate_keys: bool = True) -> dict:
    from . import lab_controller

    env_id = rt.settings.environment_id
    env = rt.environment(fresh=True)
    sessions = known_sessions(environment_id=env_id)
    cutoff = utcnow()
    ops, notes = restoration_plan(env, rt.lab, reactivate_keys, sessions, cutoff=cutoff)
    revision = environment_revision(env)
    active = _active_run_summary(env_id)
    with session_scope() as db:
        token, frozen = freeze_plan(db, "reset_preview", "lab", ops, env, sessions, rt.settings.approval_ttl_seconds,
                                    {"reactivate_keys": reactivate_keys, "active_run": active["run_id"] if active else None},
                                    cutoff=cutoff, account=rt.lab.account_id)
        ctx = lab_controller.get_context(rt)
    return {
        "mode": rt.settings.mode,
        "mode_label": rt.settings.mode_label,
        "environment_id": env_id,
        "operations": [describe_op(o, env) for o in ops],
        "operation_token": token,
        "environment_revision": revision,
        "already_baseline": not ops,
        "zero_op_verify_note": (
            "Configuration matches approved baseline; executing reset still runs verification, archival, and authorization invalidation."
            if not ops else None
        ),
        "op_digest": frozen["op_digest"],
        "session_revision": frozen["session_revision"],
        "expires_at": frozen["expires_at"],
        "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
        "dry_run_blocked": (not rt.settings.is_fixture and rt.settings.dry_run),
        "known_sessions": session_exposure(env, sessions),
        "notes": notes,
        "terraform_hint": None if rt.settings.is_fixture else
        "Also run `terraform plan` in terraform/ to review drift of Terraform-managed baseline resources.",
        "preserves": "Incident, event, simulation and verification history is preserved; the active scenario run is archived.",
        "active_run": active,
        "active_workflow": ctx.get("active_workflow"),
        "requires_workflow_coordination": bool(ctx.get("reservation") and (ctx["reservation"] or {}).get("owner_kind") == "workflow"),
        "lab_health": ctx.get("lab_health"),
        "recovery": ctx.get("recovery"),
        "never_runs": "terraform destroy is never run automatically.",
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
            validate_account(rt.adapter)
        validate_ops(ops, env, rt.lab, "reset", (rt.settings.tag_key, rt.settings.tag_value))
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
    if ops and not dry and owner_kind and owner_id and fencing_token:
        from . import lab_controller

        results = []
        digest = ops_digest(ops)
        for idx, op in enumerate(ops):
            intent_id = lab_controller.begin_operation_intent(
                rt.settings.environment_id, owner_kind, owner_id, None, fencing_token,
                digest, idx, op.model_dump(mode="json"),
            )
            try:
                res = rt.adapter.apply_changes([op], dry_run=False)
                item = res[0] if res else {"op": op.op, "target": op.target, "status": "failed"}
                results.append(item)
                lab_controller.finish_operation_intent(
                    intent_id, "APPLIED" if item.get("status") == "applied" else "FAILED", item
                )
                if item.get("status") != "applied":
                    break
            except Exception as exc:  # noqa: BLE001
                lab_controller.finish_operation_intent(intent_id, "UNCERTAIN", {"error": str(exc)[:300]})
                raise
    else:
        results = rt.adapter.apply_changes(ops, dry_run=dry) if ops else []
    with session_scope() as db:
        # A dry run changed nothing: it must not open a window that would label real changes as AegisTwin's own.
        details = {"results": results, "match": [] if dry else inc.ops_match_entries(ops), "dry_run": dry,
                   "window_start": (inc.cloudtrail_window_start() - timedelta(minutes=1)).isoformat(),
                   "window_end": (utcnow() + timedelta(minutes=30)).isoformat()}
        if automatic:
            details["automatic"] = automatic
        if not dry:
            # new exercise; floored to CloudTrail's whole-second precision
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
    from . import lab_controller
    from ..models import LabResetRow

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
        for k in ("configuration_restored", "known_sessions_contained", "legitimate_services_verified", "baseline_verified", "archived_run_id", "coordinated_workflow_id"):
            if k in fields:
                setattr(row, k, fields.pop(k))
        if fields:
            det = json.loads(row.details_json or "{}")
            det.update(fields)
            row.details_json = json.dumps(det, default=str)
        row.updated_at = now
        lab_controller.bump_context_revision(db, env_id)


def execute(rt: Runtime, req: ResetRequest, *, operator_ctx=None) -> dict:
    """Durable 11-stage lab reset executed through LabController reservation & OperationIntent journaling."""
    import secrets
    from ..models import LabRecoveryRow, LabResetRow, OperationIntentRow, WorkflowAuthorizationRow, WorkflowPreviewRow
    from . import lab_controller, report_service, scenario_workspace
    from .workflow_models import initial_reset_stage_states

    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement is required to reset the lab")
    env_id = rt.settings.environment_id
    if not rt.settings.is_fixture and rt.settings.dry_run:
        raise ServiceError(
            409,
            "dry_run_blocked",
            "AEGIS_DRY_RUN=true fails closed in Live AWS mode; set AEGIS_DRY_RUN=false before resetting real AWS resources.",
        )

    idem_key = req.idempotency_key or f"reset-{secrets.token_hex(12)}"
    digest_payload = {
        "mode": rt.settings.mode,
        "reactivate_keys": req.reactivate_keys,
        "coordinate_active_workflow": req.coordinate_active_workflow,
        "approved_by": req.approved_by,
        "operation_token_present": bool(req.operation_token),
    }

    with session_scope() as db:
        cached = lab_controller.reserve_idempotent(db, env_id, "lab_reset", idem_key, digest_payload)
        if cached is not None:
            return cached

    reset_id = f"rst-{secrets.token_hex(12)}"

    # Coordinate/acquire workflow reservation cleanly!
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
            stages["PREVIEW"]["status"] = "COMPLETED"
            stages["PREVIEW"]["started_at"] = now_iso
            stages["PREVIEW"]["finished_at"] = now_iso
            stages["ACQUIRING_OWNERSHIP"]["status"] = "COMPLETED"
            stages["ACQUIRING_OWNERSHIP"]["started_at"] = now_iso
            stages["ACQUIRING_OWNERSHIP"]["finished_at"] = now_iso
            stages["AUTHORIZATION"]["status"] = "RUNNING"
            stages["AUTHORIZATION"]["started_at"] = now_iso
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
                "reset_preview", "lab", req.operation_token, env, sessions,
                {"active_run": active["run_id"] if active else None, "account": rt.lab.account_id},
                req.approved_by,
            )
            reactivate = bool(frozen.get("reactivate_keys"))
            if req.reactivate_keys != reactivate:
                raise ServiceError(409, "preview_mismatch", "reactivate_keys differs from the approved preview; preview again")
            op_digest = frozen["op_digest"]
        else:
            reactivate = req.reactivate_keys
            ops, _notes = restoration_plan(env, rt.lab, reactivate, sessions, cutoff=utcnow())
            op_digest = ops_digest(ops)

        _advance_reset_stage(env_id, reset_id, "RESTORING")

        with lab_controller.short_mutation_lock(rt, "reset", reset_id, "restoring", fencing_token=fencing_token):
            results = apply_restoration(
                rt, env, ops, req.approved_by, dry=False,
                owner_kind="reset", owner_id=reset_id, fencing_token=fencing_token,
            )

        _advance_reset_stage(env_id, reset_id, "REDISCOVERING", configuration_restored=bool(results_match_operations(ops, results) if ops else True))
        try:
            after = rt.environment(fresh=True)
            actual = actual_verification(rt, env, sessions)
        except Exception as exc:  # noqa: BLE001
            scenario_workspace.mark_recovery("reset", f"post-restoration discovery/verification failed: {type(exc).__name__}: {exc}", env_id)
            out_inc = {
                "reset_id": reset_id, "status": "INCOMPLETE", "reset_status": "FAILED", "outcome": "RESET_INCOMPLETE",
                "results": results, "baseline_verified": False, "configuration_restored": "UNKNOWN",
                "known_sessions_contained": "UNKNOWN", "legitimate_services_verified": "UNKNOWN",
                "residual_differences": [], "remaining_differences": [],
                "warnings": [f"Restoration ran but the result could not be checked: {exc}"],
                "archived_run": None, "active_scenario_cleared": False, "op_digest": op_digest,
                "coordinated_workflow_id": coordinated_wf_id,
            }
            _advance_reset_stage(
                env_id, reset_id, "FINALIZING", status="FAILED", outcome="RESET_INCOMPLETE",
                baseline_verified=False, **{k: out_inc[k] for k in ("warnings", "op_digest")},
            )
            with session_scope() as db:
                lab_controller.save_idempotent(db, env_id, "lab_reset", idem_key, digest_payload, reset_id, out_inc, status_code=200)
            return out_inc

        _advance_reset_stage(env_id, reset_id, "VERIFYING_CONFIGURATION")
        _advance_reset_stage(env_id, reset_id, "VERIFYING_SESSIONS")
        _advance_reset_stage(env_id, reset_id, "VERIFYING_SERVICES")

        check = verify_reset(after, rt.lab, reactivate, sessions, actual=actual, fixture=rt.settings.is_fixture)
        results_complete = results_match_operations(ops, results)
        if not results_complete:
            check["warnings"].insert(0, "Restoration results are incomplete, failed, or do not match the approved operations.")
            check["baseline_verified"] = False

        ok = bool(check["baseline_verified"] and results_complete)
        restored_unverified = bool(
            not ok and results_complete and check["model_verified"]
            and "FAIL" not in (check["actual_service_availability"], check["actual_session_containment"])
        )

        _advance_reset_stage(env_id, reset_id, "ARCHIVING")
        archived = None
        if ok:
            archived = scenario_workspace.on_reset(rt, after, True, archive_run=True, reason="lab reset (verified baseline)")
        elif restored_unverified:
            # Archive honestly WITHOUT marking baseline_verified=True; persist LabRecoveryRow so next run is blocked!
            archived = scenario_workspace.on_reset(
                rt, after, False, archive_run=True, reason="lab reset (configuration restored; live verification unavailable)",
            )
            lab_controller.mark_recovery_required(
                env_id,
                reason="Reset restored configuration, but baseline verification could not be confirmed; run Baseline Reverify or Reset.",
                failed_operation="reset.verify",
                reset_id=reset_id,
                run_id=(archived or {}).get("archived_run"),
            )
        else:
            scenario_workspace.mark_recovery(
                "reset",
                "reset incomplete: " + "; ".join(check["warnings"][:2] or ["residual differences"]),
                env_id,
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

        status = "SUCCEEDED" if ok else ("RESTORED_UNVERIFIED" if restored_unverified else "INCOMPLETE")
        outcome = "RESET_VERIFIED" if ok else ("RESTORED_UNVERIFIED" if restored_unverified else "RESET_INCOMPLETE")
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
            env_id, reset_id, "FINALIZING",
            status=("COMPLETED" if ok else "FAILED"),
            outcome=outcome,
            configuration_restored=bool(results_complete and check["configuration_restored"] == "PASS"),
            known_sessions_contained=(None if check["known_sessions_contained"] == "NOT_APPLICABLE" else check["known_sessions_contained"] == "PASS"),
            legitimate_services_verified=(check["legitimate_services_verified"] == "PASS"),
            baseline_verified=ok,
            archived_run_id=(archived or {}).get("archived_run"),
            active_sessions_protected=bool(sessions),
            warnings=check["warnings"],
            op_digest=op_digest,
        )
        with session_scope() as db:
            lab_controller.save_idempotent(db, env_id, "lab_reset", idem_key, digest_payload, reset_id, final_payload, status_code=200)
        return final_payload
    finally:
        with session_scope() as db:
            lab_controller.release_workflow_reservation(db, env_id, reset_id, fencing_token=fencing_token)
