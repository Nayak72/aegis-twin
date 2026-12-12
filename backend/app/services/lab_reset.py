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


def known_sessions(now=None) -> list:
    """Controlled role sessions recorded in scenario evidence that are still valid now (metadata only, never secrets)."""
    now = now or utcnow()
    out, seen = [], set()
    with session_scope() as db:
        for row in db.scalars(select(IncidentRow).where(IncidentRow.run_id.is_not(None))).all():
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
        row = next((r for r in db.scalars(select(OperationRow).where(OperationRow.kind == kind, OperationRow.reference == reference,
                                                                     OperationRow.status == "PENDING").order_by(OperationRow.id.desc())).all()
                    if tokens_match(json.loads(r.details_json).get("token"), token)), None)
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
    env = rt.environment(fresh=True)
    sessions = known_sessions()
    cutoff = utcnow()
    ops, notes = restoration_plan(env, rt.lab, reactivate_keys, sessions, cutoff=cutoff)
    revision = environment_revision(env)
    active = _active_run_summary()
    with session_scope() as db:
        token, frozen = freeze_plan(db, "reset_preview", "lab", ops, env, sessions, rt.settings.approval_ttl_seconds,
                                    {"reactivate_keys": reactivate_keys, "active_run": active["run_id"] if active else None},
                                    cutoff=cutoff, account=rt.lab.account_id)
    return {"mode": rt.settings.mode, "operations": [describe_op(o, env) for o in ops], "operation_token": token,
            "environment_revision": revision, "already_baseline": not ops, "op_digest": frozen["op_digest"],
            "session_revision": frozen["session_revision"], "expires_at": frozen["expires_at"],
            "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
            "known_sessions": session_exposure(env, sessions), "notes": notes,
            "terraform_hint": None if rt.settings.is_fixture else
            "Also run `terraform plan` in terraform/ to review drift of Terraform-managed baseline resources.",
            "preserves": "Incident, event, simulation and verification history is preserved; the active scenario run is archived.",
            "active_run": active,
            "never_runs": "terraform destroy is never run automatically."}


def _active_run_summary() -> dict | None:
    from . import scenario_workspace

    with session_scope() as db:
        row = scenario_workspace._active_row(db)
        return scenario_workspace.run_dict(row) if row else None


def apply_restoration(rt: Runtime, env, ops: list[ChangeOp], approved_by: str | None, dry: bool, automatic: str | None = None) -> list[dict]:
    try:
        if not rt.settings.is_fixture:
            validate_account(rt.adapter)
        validate_ops(ops, env, rt.lab, "reset", (rt.settings.tag_key, rt.settings.tag_value))
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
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


def execute(rt: Runtime, req: ResetRequest) -> dict:
    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement is required to reset the lab")
    with rt.exclusive("lab_reset.execute"):
        env = rt.environment(fresh=True)
        sessions = known_sessions()
        active = _active_run_summary()
        # Executes exactly the approved, stored operations - only if the lab, session context and active run are unchanged.
        ops, frozen = load_frozen("reset_preview", "lab", req.operation_token, env, sessions,
                                  {"active_run": active["run_id"] if active else None, "account": rt.lab.account_id}, req.approved_by)
        reactivate = bool(frozen.get("reactivate_keys"))
        if req.reactivate_keys != reactivate:
            raise ServiceError(409, "preview_mismatch", "reactivate_keys differs from the approved preview; preview again")
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        results = apply_restoration(rt, env, ops, req.approved_by, dry)
        if dry:
            return {"status": "DRY_RUN", "results": results, "baseline_verified": None, "configuration_restored": "UNKNOWN",
                    "known_sessions_contained": "UNKNOWN", "legitimate_services_verified": "UNKNOWN", "residual_differences": [],
                    "remaining_differences": [], "warnings": ["Dry run: no AWS configuration changed; the active run is not archived."],
                    "archived_run": None, "active_scenario_cleared": False, "environment_revision": environment_revision(env),
                    "op_digest": frozen["op_digest"]}
        from . import scenario_workspace

        try:
            after = rt.environment(fresh=True)
            actual = actual_verification(rt, env, sessions)
        except Exception as exc:  # noqa: BLE001 - discovery/verification failure after mutation: never a success
            scenario_workspace.mark_recovery("reset", f"post-restoration discovery/verification failed: {type(exc).__name__}: {exc}")
            return {"status": "INCOMPLETE", "results": results, "baseline_verified": False, "configuration_restored": "UNKNOWN",
                    "known_sessions_contained": "UNKNOWN", "legitimate_services_verified": "UNKNOWN", "residual_differences": [],
                    "remaining_differences": [], "warnings": [f"Restoration ran but the result could not be checked: {exc}"],
                    "archived_run": None, "active_scenario_cleared": False, "op_digest": frozen["op_digest"]}
        check = verify_reset(after, rt.lab, reactivate, sessions, actual=actual, fixture=rt.settings.is_fixture)
        results_complete = results_match_operations(ops, results)
        if not results_complete:
            check["warnings"].insert(0, "Restoration results are incomplete, failed, or do not match the approved operations.")
            check["baseline_verified"] = False
        ok = check["baseline_verified"] and results_complete
        restored_unverified = (not ok and results_complete and check["model_verified"]
                               and "FAIL" not in (check["actual_service_availability"], check["actual_session_containment"]))
        status = "SUCCEEDED" if ok else ("RESTORED_UNVERIFIED" if restored_unverified else "INCOMPLETE")
        archived = None
        if ok:
            archived = scenario_workspace.on_reset(rt, after, True)
        elif restored_unverified:
            # Configuration restored per the model but not confirmed live: archived with that limitation stated, never as verified.
            archived = scenario_workspace.on_reset(rt, after, True, reason="lab reset (configuration restored; live verification unavailable)")
        else:
            scenario_workspace.mark_recovery("reset", "reset incomplete: " + "; ".join(check["warnings"][:2] or ["residual differences"]))
        return {"status": status, "results": results, **check, "notes": [],
                "remaining_differences": check["residual_differences"], "archived_run": archived,
                "active_scenario_cleared": bool(archived), "environment_revision": environment_revision(after),
                "op_digest": frozen["op_digest"]}
