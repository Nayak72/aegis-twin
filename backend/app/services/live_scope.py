"""Review-only preparation for an explicitly authorized Live Firebase Spark workflow."""
from __future__ import annotations

import uuid

from ..core.changes import apply_ops, describe_op, environment_revision
from ..core.safety import SafetyError, validate_ops
from ..database import session_scope
from ..errors import ServiceError, conflict
from . import scenario_service, scenario_workspace as ws
from .lab_reset import freeze_plan, ops_digest


def prepare(rt, scenario_id: str) -> dict:
    """Freeze a validated Firebase Spark activation plan for review without mutating cloud state."""
    if rt.settings.mode != "firebase" or rt.settings.dry_run:
        raise conflict("live_scope_mode_required", "Activation scope review requires Live Firebase mode with AEGIS_DRY_RUN=false.")
    sc = ws._scenario(rt, scenario_id)
    with rt.exclusive("live_scope.prepare"):
        check_operator = getattr(rt.adapter, "validate_operator", None)
        if not callable(check_operator):
            raise ServiceError(412, "operator_identity_required", "The Firebase execution principal cannot be validated.")
        operator = check_operator()
        caller_principal = operator.get("principal") or operator.get("caller_principal")
        if operator.get("status") != "PASS" or not caller_principal or operator.get("project_id") != rt.lab.project_id:
            raise ServiceError(412, "operator_identity_required", "Firebase operator principal validation failed.")
        preconditions = scenario_service.live_preconditions(rt, sc)
        if not preconditions or any(item.get("status") != "PASS" for item in preconditions):
            raise ServiceError(412, "preconditions_failed", "Live Firebase activation preconditions did not pass.", {"preconditions": preconditions})
        env = rt.environment(fresh=True)
        if (
            not env.discovery_complete
            or env.project_id != rt.lab.project_id
            or env.project_id != rt.settings.firebase_project_id
        ):
            raise ServiceError(412, "discovery_scope_mismatch", "Firebase discovery did not confirm configured dedicated project.")
        plan = ws._switch_plan(rt, scenario_id, env)
        try:
            restoration_checks = validate_ops(plan["restore"], env, rt.lab, "reset")
            baseline = apply_ops(env, plan["restore"])
            setup_checks = validate_ops(plan["setup"], baseline, rt.lab, "scenario")
        except (SafetyError, ValueError) as exc:
            raise ServiceError(412, "activation_scope_rejected", str(exc)) from exc
        scope_id = uuid.uuid4().hex
        with session_scope() as db:
            _, frozen = freeze_plan(
                db,
                "scenario_activation_review",
                scenario_id,
                plan["restore"] + plan["setup"],
                env,
                plan["sessions"],
                rt.settings.approval_ttl_seconds,
                {
                    "previous_run": plan["previous_run"],
                    "scenario": scenario_id,
                    "restore_count": len(plan["restore"]),
                    "setup_digest": ops_digest(plan["setup"]),
                    "review_scope_id": scope_id,
                    "cloud_principal": caller_principal,
                },
                cutoff=plan["cutoff"],
                project_id=rt.lab.project_id,
            )
        return {
            "scope_id": scope_id,
            "status": "REVIEW_ONLY",
            "authorized": False,
            "scenario_id": scenario_id,
            "mode": "firebase_live",
            "project_id": env.project_id,
            "project_number": env.project_number,
            "region": env.region,
            "cloud_principal": caller_principal,
            "environment_revision": environment_revision(env),
            "activation_digest": frozen["op_digest"],
            "expires_at": frozen["expires_at"],
            "previous_run": plan["previous_run"],
            "affected_identity": sc["affected_identity"],
            "critical_targets": sc["critical_targets"],
            "activity": sc["controlled_activity"],
            "discovery": {
                "complete": env.discovery_complete,
                "guardrail_visibility": env.guardrail_visibility,
                "authorization_uncertainty": env.authorization_uncertainty(),
            },
            "automatic_guardrail_check": {
                "status": "PASS"
                if env.guardrail_visibility in ("complete", "standalone_no_org") and not env.authorization_uncertainty()
                else "UNKNOWN",
                "detail": "Automatic containment requires resolved IAM guardrail visibility.",
            },
            "baseline_restoration": [describe_op(op, env) for op in plan["restore"]],
            "scenario_setup": [describe_op(op, baseline) for op in plan["setup"]],
            "known_sessions": plan["session_exposure"],
            "notes": plan["notes"],
            "safety_checks": restoration_checks + setup_checks,
            "preconditions": preconditions,
            "containment_scope": {"status": "NOT_AUTHORIZED", "reason": "Requires live evidence and fresh counterfactual simulation."},
            "actual_cloud_changes": False,
        }
