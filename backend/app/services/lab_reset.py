"""Allowlisted lab reset: restore approved baseline policies, remove scenario/containment policies, re-enable keys."""
from __future__ import annotations

import json
import uuid
from datetime import timedelta

from ..core.changes import describe_op, environment_revision, restore_policy_ops, restore_resource_policy_ops
from ..core.lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, utcnow
from ..core.safety import SafetyError, approval_expiry, validate_account, validate_ops
from ..database import session_scope
from ..errors import ServiceError, bad_request
from ..schemas import ChangeOp, ResetRequest
from . import incident_service as inc
from .runtime import Runtime


def reset_ops(env, lab, reactivate_keys: bool) -> list[ChangeOp]:
    ops: list[ChangeOp] = []
    for target in sorted(REMEDIABLE_IDENTITIES):
        ops += restore_policy_ops(env, lab, target, keep_containment=False)
        ident = env.identity(target)
        if reactivate_keys and ident is not None:
            for k in ident.access_keys:
                if k.designated and k.status != "Active":
                    ops.append(ChangeOp(op="set_access_key_status", target=target, access_key_id=k.access_key_id, status="Active",
                                        description="Re-activate designated controlled lab key (explicitly approved)"))
    for bucket in sorted(REMEDIABLE_RESOURCES):
        ops += restore_resource_policy_ops(env, lab, bucket)
    return ops


def preview(rt: Runtime, reactivate_keys: bool = True) -> dict:
    env = rt.environment(fresh=True)
    ops = reset_ops(env, rt.lab, reactivate_keys)
    revision = environment_revision(env)
    token = inc.new_token()
    with session_scope() as db:
        inc.record_operation(db, "reset_preview", "lab", {"token": token, "revision": revision, "reactivate_keys": reactivate_keys,
                                                          "expires_at": approval_expiry(rt.settings.approval_ttl_seconds).isoformat()},
                             status="PENDING")
    return {"mode": rt.settings.mode, "operations": [describe_op(o, env) for o in ops], "operation_token": token,
            "environment_revision": revision, "already_baseline": not ops,
            "dry_run": rt.settings.dry_run and not rt.settings.is_fixture,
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


def execute(rt: Runtime, req: ResetRequest) -> dict:
    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement is required to reset the lab")
    with rt.lock:
        env = rt.environment(fresh=True)
        revision = environment_revision(env)
        with session_scope() as db:
            op_row = inc._consume_operation(db, "reset_preview", "lab", req.operation_token, revision)
            op_row.approved_by = req.approved_by
            # The approval covers exactly what was previewed; the request cannot widen it.
            reactivate = bool(json.loads(op_row.details_json).get("reactivate_keys"))
        if req.reactivate_keys != reactivate:
            raise ServiceError(409, "preview_mismatch", "reactivate_keys differs from the approved preview; preview again")
        ops = reset_ops(env, rt.lab, reactivate)
        try:
            if not rt.settings.is_fixture:
                validate_account(rt.adapter)
            validate_ops(ops, env, rt.lab, "reset", (rt.settings.tag_key, rt.settings.tag_value))
        except SafetyError as exc:
            raise ServiceError(403, "safety_rejected", str(exc)) from exc
        if hasattr(rt.adapter, "role_sessions"):
            rt.adapter.role_sessions.clear()  # stop using controlled scenario sessions
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        results = rt.adapter.apply_changes(ops, dry_run=dry) if ops else []
        with session_scope() as db:
            details = {"results": results, "match": inc.ops_match_entries(ops),
                       "window_start": (utcnow() - timedelta(minutes=1)).isoformat(),
                       "window_end": (utcnow() + timedelta(minutes=30)).isoformat()}
            if not dry:
                details["boundary"] = {"id": f"reset-{uuid.uuid4().hex[:8]}", "at": utcnow().isoformat()}  # new exercise
            inc.record_operation(db, "reset", "lab", details, approved_by=req.approved_by)
        after = rt.environment(fresh=True)
        remaining = reset_ops(after, rt.lab, reactivate)
        baseline_ok = not remaining
        from . import scenario_workspace

        archived = None if dry else scenario_workspace.on_reset(rt, after, baseline_ok)
        return {"status": "DRY_RUN" if dry else ("SUCCEEDED" if baseline_ok else "INCOMPLETE"), "results": results,
                "archived_run": archived, "active_scenario_cleared": bool(archived),
                "baseline_verified": baseline_ok if not dry else None, "remaining_differences": [describe_op(o, after) for o in remaining],
                "environment_revision": environment_revision(after)}
