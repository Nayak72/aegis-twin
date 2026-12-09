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

import json
import uuid
from datetime import timedelta

from sqlalchemy import select

from ..core.attack_analysis import analyze
from ..core.changes import deny_policy, describe_op, environment_revision, restore_policy_ops, restore_resource_policy_ops, \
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


def restoration_plan(env, lab, reactivate_keys: bool, sessions=None, now=None) -> tuple[list[ChangeOp], list[str]]:
    """Baseline restoration that keeps known valid sessions contained: roles with live controlled sessions keep their
    containment deny, and receive the revoke-older-sessions deny if they have none."""
    now = now or utcnow()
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
                                document=deny_policy([revoke_sessions_statement(now)]),
                                description="Contain known controlled role sessions until they expire (revoke-older-sessions deny)"))
        notes.append(f"Containment retained/applied on {', '.join(sorted(roles))} while known controlled sessions remain valid.")
    return ops, notes


def verify_reset(env, lab, reactivate_keys: bool, sessions, now=None) -> dict:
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
    return {"configuration_restored": config, "known_sessions_contained": contained if sessions else "PASS",
            "legitimate_services_verified": svc, "baseline_verified": config == "PASS" and contained in ("PASS",) and svc == "PASS",
            "residual_differences": [describe_op(o, env) for o in remaining], "known_sessions": exposure, "warnings": warnings,
            "session_check_method": "model (permission engine) — AWS-issued credentials are not revoked by deleting local references"}


def preview(rt: Runtime, reactivate_keys: bool = True) -> dict:
    env = rt.environment(fresh=True)
    sessions = known_sessions()
    ops, notes = restoration_plan(env, rt.lab, reactivate_keys, sessions)
    revision = environment_revision(env)
    token = inc.new_token()
    with session_scope() as db:
        inc.record_operation(db, "reset_preview", "lab", {"token": token, "revision": revision, "reactivate_keys": reactivate_keys,
                                                          "expires_at": approval_expiry(rt.settings.approval_ttl_seconds).isoformat()},
                             status="PENDING")
    return {"mode": rt.settings.mode, "operations": [describe_op(o, env) for o in ops], "operation_token": token,
            "environment_revision": revision, "already_baseline": not ops,
            "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
            "known_sessions": session_exposure(env, sessions), "notes": notes,
            "terraform_hint": None if rt.settings.is_fixture else
            "Also run `terraform plan` in terraform/ to review drift of Terraform-managed baseline resources.",
            "preserves": "Incident, event, simulation and verification history is preserved; the active scenario run is archived.",
            "active_run": _active_run_summary(),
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
        details = {"results": results, "match": inc.ops_match_entries(ops),
                   "window_start": (utcnow() - timedelta(minutes=1)).isoformat(),
                   "window_end": (utcnow() + timedelta(minutes=30)).isoformat()}
        if automatic:
            details["automatic"] = automatic
        if not dry:
            details["boundary"] = {"id": f"reset-{uuid.uuid4().hex[:8]}", "at": utcnow().isoformat()}  # new exercise
        inc.record_operation(db, "reset", "lab", details, approved_by=approved_by)
    return results


def execute(rt: Runtime, req: ResetRequest) -> dict:
    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement is required to reset the lab")
    with rt.lock:
        env = rt.environment(fresh=True)
        revision = environment_revision(env)
        with session_scope() as db:
            op_row = inc._consume_operation(db, "reset_preview", "lab", req.operation_token, revision)
            op_row.approved_by = req.approved_by
            reactivate = bool(json.loads(op_row.details_json).get("reactivate_keys"))
        if req.reactivate_keys != reactivate:
            raise ServiceError(409, "preview_mismatch", "reactivate_keys differs from the approved preview; preview again")
        sessions = known_sessions()
        ops, notes = restoration_plan(env, rt.lab, reactivate, sessions)
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        results = apply_restoration(rt, env, ops, req.approved_by, dry)
        if dry:
            return {"status": "DRY_RUN", "results": results, "baseline_verified": None, "configuration_restored": "UNKNOWN",
                    "known_sessions_contained": "UNKNOWN", "legitimate_services_verified": "UNKNOWN", "residual_differences": [],
                    "remaining_differences": [], "warnings": ["Dry run: no AWS configuration changed; the active run is not archived."],
                    "archived_run": None, "active_scenario_cleared": False, "environment_revision": revision}
        after = rt.environment(fresh=True)
        check = verify_reset(after, rt.lab, reactivate, sessions)
        failed_ops = [r for r in results if r.get("status") not in ("applied",)]
        if failed_ops:
            check["warnings"].insert(0, f"{len(failed_ops)} restoration operation(s) did not apply")
        ok = check["baseline_verified"] and not failed_ops
        from . import scenario_workspace

        archived = scenario_workspace.on_reset(rt, after, ok)
        if not ok:
            scenario_workspace.mark_recovery("reset", "reset incomplete: " + "; ".join(check["warnings"][:2] or ["residual differences"]))
        return {"status": "SUCCEEDED" if ok else "INCOMPLETE", "results": results, **check, "notes": notes,
                "remaining_differences": check["residual_differences"], "archived_run": archived,
                "active_scenario_cleared": bool(archived), "environment_revision": environment_revision(after)}
