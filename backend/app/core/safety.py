"""Backend-enforced safety gate for GCP laboratory mutations."""
from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta

from ..schemas import ChangeOp, Environment
from .lab_model import (
    PROTECTED_IDENTITIES,
    REMEDIABLE_IDENTITIES,
    REMEDIABLE_RESOURCES,
    LabMap,
    approved_project_bindings,
    approved_resource_bindings,
    approved_sa_bindings,
    as_utc,
    containment_prefix,
    principal_email,
    utcnow,
)

SCENARIO_ROLES_ALLOWED = {
    "roles/storage.objectViewer",
    "roles/iam.serviceAccountTokenCreator",
    "roles/run.invoker",
}


class SafetyError(PermissionError):
    """Operation rejected by the safety gate."""


def validate_project(adapter) -> dict:
    """Live-mutation gate: verify active project ID/number match config and validate operator principal."""
    allowed_pid = adapter.allowed_project()
    validate_op = getattr(adapter, "validate_operator", None)
    if validate_op is not None:
        result = validate_op()
        if result["status"] != "PASS":
            raise SafetyError(f"GCP operator identity check failed: {result['detail']}")
        return {"check": "project", "status": "PASS", "detail": result["detail"], "principal": result.get("principal", "")}
    try:
        actual = adapter.caller_project()
    except Exception as exc:  # noqa: BLE001
        raise SafetyError(f"cannot verify active GCP project: {type(exc).__name__}") from exc
    if not allowed_pid or actual != allowed_pid:
        raise SafetyError(f"project {actual} is not the allowed dedicated lab project {allowed_pid}")
    return {"check": "project", "status": "PASS", "detail": f"project {actual} verified"}


# Compatibility alias during service migration
validate_account = validate_project


def validate_ops(
    ops: list[ChangeOp],
    env: Environment,
    lab: LabMap,
    kind: str,
    allowed_snapshots: list[dict] | None = None,
) -> list[dict]:
    """Validate every ChangeOp target, project scope, and allowlist before mutation."""
    if kind not in {"remediation", "rollback", "reset", "scenario"}:
        raise SafetyError(f"unknown operation kind {kind}")
    checks: list[dict] = []
    protected_emails = {lab.sa_email(lid) for lid in PROTECTED_IDENTITIES if lid in lab.names}
    lab_member_emails = {lab.sa_email(lid) for lid in REMEDIABLE_IDENTITIES if lid in lab.names} | {
        lab.sa_email("document") if "document" in lab.names else ""
    }
    prefix = containment_prefix()

    for op in ops:
        # 1. Verify target belongs strictly to configured project
        if op.resource_name and env.project_id not in op.resource_name and op.target_type != "bucket":
            raise SafetyError(f"resource {op.resource_name} is outside configured lab project {env.project_id}")

        if op.op == "set_service_account_enabled":
            if op.target not in REMEDIABLE_IDENTITIES:
                raise SafetyError(f"{op.target} is protected and cannot be disabled/enabled")
            ident = env.identity(op.target)
            if ident is None or ident.protected:
                raise SafetyError(f"{op.target} is protected or missing")
            if kind == "remediation" and op.enabled is not False:
                raise SafetyError("remediation may only disable an eligible controlled service account, never enable it")
            checks.append({"check": f"{op.op} {op.target}", "status": "PASS", "detail": f"eligible lab SA {ident.email}"})
            continue

        if op.op in ("put_deny_policy_rule", "delete_deny_policy_rule"):
            name = (op.deny_policy.name if op.deny_policy else None) or op.resource_name
            if not prefix or prefix not in (name or ""):
                raise SafetyError("only AegisTwin-owned containment deny policies may be modified")
            checks.append({"check": f"{op.op} {name}", "status": "PASS", "detail": "AegisTwin-owned deny policy"})
            continue

        # IAM binding mutations
        member_email = principal_email(op.member) if op.member else None
        if member_email and member_email in lab.operator_principals and op.target_type == "project":
            raise SafetyError("project-level controller/operator bindings are protected from modification")
        if op.target == "controller" and op.target_type == "service_account":
            raise SafetyError("controller service account IAM policy is protected")

        if op.target_type == "service_account":
            if op.target not in REMEDIABLE_IDENTITIES:
                raise SafetyError(f"service account {op.target} is protected and outside allowlist")
            ident = env.identity(op.target)
            if ident is None or ident.resource_name != lab.full_resource_name(op.target):
                raise SafetyError(f"service account {op.target} resource mismatch")
            if op.op == "add_iam_binding_member":
                approved = {(b.role, m) for b in approved_sa_bindings(lab, op.target) for m in b.members}
                is_scenario_impersonation = (
                    kind == "scenario" and op.target == "analytics" and op.role == "roles/iam.serviceAccountTokenCreator" and member_email in lab_member_emails
                )
                is_approved = (op.role, op.member) in approved
                if not (is_approved or is_scenario_impersonation or kind == "rollback"):
                    raise SafetyError(f"disallowed SA binding ({op.role}, {op.member}) for {kind}")
            elif op.op == "remove_iam_binding_member":
                if member_email and member_email not in lab_member_emails:
                    raise SafetyError(f"cannot remove non-lab member {op.member} from {op.target}")

        elif op.target_type in ("bucket", "cloud_run"):
            if op.target not in REMEDIABLE_RESOURCES:
                raise SafetyError(f"resource {op.target} is outside remediable allowlist")
            res = env.resource(op.target)
            if res is None or res.protected or res.monitoring:
                raise SafetyError(f"resource {op.target} is protected or missing")
            if res.resource_name != lab.full_resource_name(op.target):
                raise SafetyError(f"resource {op.target} name mismatch")
            if op.op == "add_iam_binding_member":
                approved = {(b.role, m) for b in approved_resource_bindings(lab, op.target) for m in b.members}
                is_approved = (op.role, op.member) in approved
                is_scenario = kind == "scenario" and op.role in SCENARIO_ROLES_ALLOWED and member_email in lab_member_emails
                if not (is_approved or is_scenario or kind == "rollback"):
                    raise SafetyError(f"disallowed resource binding ({op.role}, {op.member}) on {op.target}")
            elif op.op == "remove_iam_binding_member":
                if member_email and member_email in protected_emails:
                    raise SafetyError(f"cannot remove protected service account {op.member} from {op.target}")
                if member_email and member_email not in lab_member_emails:
                    raise SafetyError(f"cannot remove external/system member {op.member} from {op.target}")

        elif op.target_type == "project":
            if op.op == "restore_iam_policy_bindings" and kind != "rollback":
                raise SafetyError("project-level policy replacement is disallowed outside verified rollback snapshots")
            approved = {(b.role, m) for b in approved_project_bindings(lab) for m in b.members}
            if op.op in ("add_iam_binding_member", "remove_iam_binding_member"):
                if member_email not in lab_member_emails:
                    raise SafetyError(f"cannot mutate project binding for non-lab member {op.member}")
                if op.op == "add_iam_binding_member" and (op.role, op.member) not in approved and kind != "rollback":
                    raise SafetyError(f"cannot grant project-level role {op.role} outside approved baseline")

        checks.append(
            {
                "check": f"{op.op} {op.target}",
                "status": "PASS",
                "detail": "allowlisted GCP lab target and scoped IAM change verified",
            }
        )
    return checks


def new_token() -> str:
    return secrets.token_hex(16)


def tokens_match(a: str | None, b: str | None) -> bool:
    return bool(a and b) and hmac.compare_digest(a, b)


def approval_expiry(ttl_seconds: int) -> datetime:
    return utcnow() + timedelta(seconds=ttl_seconds)


def check_not_expired(expires_at: datetime) -> None:
    if utcnow() > as_utc(expires_at):
        raise SafetyError("approval has expired; re-approve the operation")
