"""Review-only preparation for a future, explicitly authorized live workflow.

An activation plan is frozen server-side, but this module never authorizes or
executes it. Containment is intentionally unresolved until real evidence and a
fresh simulation exist; an activation scope alone must never grant containment.
"""
from __future__ import annotations

import uuid

from ..core.changes import apply_ops, describe_op, environment_revision
from ..core.safety import SafetyError, validate_ops
from ..database import session_scope
from ..errors import ServiceError, conflict
from . import scenario_service, scenario_workspace as ws
from .lab_reset import freeze_plan, ops_digest


def _redact(value, keys):
    if isinstance(value, str):
        for key in keys:
            value = value.replace(key, "[designated key]")
        return value
    if isinstance(value, list):
        return [_redact(item, keys) for item in value]
    if isinstance(value, dict):
        return {key: ("[designated key]" if key == "access_key_id" and item else _redact(item, keys))
                for key, item in value.items()}
    return value


def prepare(rt, scenario_id: str) -> dict:
    """Freeze a validated activation plan for review, with no AWS mutations.

    The opaque scope identifier is not an execution credential. The stored
    plan's token is never returned here and no automatic live start exists.
    """
    if rt.settings.mode != "aws" or rt.settings.dry_run:
        raise conflict("live_scope_mode_required", "Activation scope review requires live AWS mode.")
    sc = ws._scenario(rt, scenario_id)
    with rt.exclusive("live_scope.prepare"):
        check_operator = getattr(rt.adapter, "validate_operator", None)
        if not callable(check_operator):
            raise ServiceError(412, "operator_identity_required", "The exact AWS operator identity cannot be validated.")
        operator = check_operator()
        if (operator.get("status") != "PASS" or not operator.get("caller_arn")
                or operator.get("account") != rt.lab.account_id):
            raise ServiceError(412, "operator_identity_required", "The AWS operator identity could not be validated.")
        preconditions = scenario_service.live_preconditions(rt, sc)
        if not preconditions or any(item.get("status") != "PASS" for item in preconditions):
            raise ServiceError(412, "preconditions_failed", "Live activation preconditions did not pass.",
                               {"preconditions": preconditions})
        env = rt.environment(fresh=True)
        if (not env.discovery_complete or env.account_id != rt.lab.account_id or env.region != rt.lab.region
                or env.account_id != rt.settings.allowed_account_id or env.region != rt.settings.aws_region):
            raise ServiceError(412, "discovery_scope_mismatch", "Discovery did not confirm the configured lab account and region.")
        plan = ws._switch_plan(rt, scenario_id, env)
        tag = (rt.settings.tag_key, rt.settings.tag_value)
        try:
            restoration_checks = validate_ops(plan["restore"], env, rt.lab, "reset", tag)
            baseline = apply_ops(env, plan["restore"])
            setup_checks = validate_ops(plan["setup"], baseline, rt.lab, "scenario", tag)
        except (SafetyError, ValueError) as exc:
            raise ServiceError(412, "activation_scope_rejected", str(exc)) from exc
        scope_id = uuid.uuid4().hex
        with session_scope() as db:
            _, frozen = freeze_plan(db, "scenario_activation_review", scenario_id, plan["restore"] + plan["setup"], env,
                                    plan["sessions"], rt.settings.approval_ttl_seconds,
                                    {"previous_run": plan["previous_run"], "scenario": scenario_id,
                                     "restore_count": len(plan["restore"]), "setup_digest": ops_digest(plan["setup"]),
                                     "review_scope_id": scope_id, "operator_arn": operator["caller_arn"]},
                                    cutoff=plan["cutoff"], account=rt.lab.account_id)
        result = {"scope_id": scope_id, "status": "REVIEW_ONLY", "authorized": False,
                  "scenario_id": scenario_id, "mode": "aws_live", "account": env.account_id, "region": env.region,
                  "operator_arn": operator["caller_arn"], "environment_revision": environment_revision(env),
                  "activation_digest": frozen["op_digest"], "expires_at": frozen["expires_at"],
                  "previous_run": plan["previous_run"], "affected_identity": sc["affected_identity"],
                  "critical_targets": sc["critical_targets"], "activity": sc["aws_activity"],
                  "discovery": {"complete": env.discovery_complete, "guardrail_visibility": env.guardrail_visibility,
                                "authorization_uncertainty": env.authorization_uncertainty()},
                  "automatic_guardrail_check": {"status": "PASS" if env.guardrail_visibility in ("complete", "not_in_organization")
                                                and not env.authorization_uncertainty() else "UNKNOWN",
                                                "detail": "Automatic containment requires known authorization guardrails; "
                                                          "this is one precondition, not permission to execute."},
                  "baseline_restoration": [describe_op(op, env) for op in plan["restore"]],
                  "scenario_setup": [describe_op(op, baseline) for op in plan["setup"]],
                  "known_sessions": plan["session_exposure"], "notes": plan["notes"],
                  "safety_checks": restoration_checks + setup_checks, "preconditions": preconditions,
                  "containment_scope": {"status": "NOT_AUTHORIZED", "reason": "Requires live evidence and a fresh simulation."},
                  "actual_aws_changes": False}
        keys = [key.access_key_id for identity in env.identities for key in identity.access_keys if key.access_key_id]
        return _redact(result, keys)
