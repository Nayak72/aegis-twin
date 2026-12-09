"""Backend-enforced safety gate. All mutating workflows call these checks."""
from __future__ import annotations

import hmac
import secrets
from datetime import datetime, timedelta

from ..schemas import ChangeOp, Environment
from .lab_model import REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, LabMap, approved_resource_policy, approved_policies, approved_trust, as_utc, containment_prefix, utcnow

SCENARIO_PREFIX = "aegistwin-scenario-"


class SafetyError(PermissionError):
    """Operation rejected by the safety gate."""


def validate_account(adapter) -> dict:
    """Live-mutation gate: the caller must be in the allowed lab account AND (where the adapter resolves the caller
    through STS) be one of the explicitly authorized operator principals, matched by exact ARN."""
    allowed = adapter.allowed_account()
    validate_operator = getattr(adapter, "validate_operator", None)
    if validate_operator is not None:
        result = validate_operator()
        if result["status"] != "PASS":
            raise SafetyError(f"operator identity check failed: {result['detail']}")
        return {"check": "account", "status": "PASS", "detail": result["detail"]}
    try:
        actual = adapter.caller_account()
    except Exception as exc:  # noqa: BLE001
        raise SafetyError(f"cannot verify AWS account: {type(exc).__name__}") from exc
    if not allowed or actual != allowed:
        raise SafetyError(f"account {actual} is not the allowed lab account")
    return {"check": "account", "status": "PASS", "detail": f"caller account {actual} matches allowed lab account"}


def validate_ops(ops: list[ChangeOp], env: Environment, lab: LabMap, kind: str, tag: tuple[str, str],
                 allowed_documents: list[dict] | None = None) -> list[dict]:
    """Validate every op target and payload. kind: remediation | rollback | reset | scenario."""
    if kind not in {"remediation", "rollback", "reset", "scenario"}:
        raise SafetyError(f"unknown operation kind {kind}")
    checks = []
    prefix = containment_prefix()
    for op in ops:
        if op.op == "put_resource_policy":
            checks.append(_validate_resource_op(op, env, lab, kind, tag, allowed_documents))
            continue
        if op.target not in REMEDIABLE_IDENTITIES:
            raise SafetyError(f"{op.target} is not in the remediation allowlist (protected or unknown)")
        ident = env.identity(op.target)
        if ident is None:
            raise SafetyError(f"{op.target} not present in current environment")
        if ident.protected:
            raise SafetyError(f"{op.target} is protected")
        if ident.name in lab.operator_names or ident.arn in lab.operator_arns or ident.name.lower() == "root":
            raise SafetyError("operator/provisioning/root identities can never be modified")
        if ident.arn != lab.arn(op.target):
            raise SafetyError(f"{op.target} ARN mismatch: {ident.arn}")
        if ident.tags.get(tag[0]) != tag[1]:
            raise SafetyError(f"{op.target} is missing lab tag {tag[0]}={tag[1]}")
        if op.op == "put_inline_policy":
            approved = approved_policies(lab, op.target)
            doc = op.document or {}
            stmts = doc.get("Statement") or []
            stmts = stmts if isinstance(stmts, list) else [stmts]
            is_approved = op.policy_name in approved and doc == approved[op.policy_name]
            is_containment = op.policy_name.startswith(prefix) and stmts and all(s.get("Effect") == "Deny" for s in stmts)
            is_scenario = kind == "scenario" and op.policy_name.startswith(SCENARIO_PREFIX)
            is_restore = kind == "rollback" and allowed_documents is not None and doc in allowed_documents
            if not (is_approved or is_containment or is_scenario or is_restore):
                raise SafetyError(f"policy {op.policy_name} is not an approved template for {kind}")
        elif op.op == "put_trust_policy":
            is_approved = ident.type == "IAM_ROLE" and op.document == approved_trust(lab, op.target)
            is_restore = kind == "rollback" and allowed_documents is not None and op.document in allowed_documents
            if not (is_approved or is_restore):
                raise SafetyError(f"trust policy for {op.target} is not the approved baseline")
        elif op.op == "delete_inline_policy":
            if not op.policy_name:
                raise SafetyError("delete requires a policy name")
        elif op.op == "set_access_key_status":
            key = next((k for k in ident.access_keys if k.access_key_id == op.access_key_id), None)
            if key is None or not key.designated:
                raise SafetyError("only the designated controlled lab access key may be changed")
            if kind == "remediation" and op.status != "Inactive":
                raise SafetyError("remediation may only deactivate keys")
        checks.append({"check": f"{op.op} {op.target}", "status": "PASS",
                       "detail": "allowlisted lab identity, ARN and tag match, approved template"})
    return checks


def _validate_resource_op(op: ChangeOp, env: Environment, lab: LabMap, kind: str, tag: tuple[str, str],
                          allowed_documents: list[dict] | None) -> dict:
    if op.target not in REMEDIABLE_RESOURCES:
        raise SafetyError(f"{op.target} is not a remediable resource (monitoring/protected or unknown)")
    res = env.resource(op.target)
    if res is None or res.protected or res.monitoring:
        raise SafetyError(f"{op.target} is protected or missing")
    if res.arn != lab.arn(op.target):
        raise SafetyError(f"{op.target} ARN mismatch: {res.arn}")
    if res.tags.get(tag[0]) != tag[1]:
        raise SafetyError(f"{op.target} is missing lab tag {tag[0]}={tag[1]}")
    approved = approved_resource_policy(lab, op.target)
    is_restore = kind == "rollback" and allowed_documents is not None and op.document in allowed_documents
    if op.document != approved and not is_restore:
        raise SafetyError(f"bucket policy for {op.target} is not the approved template")
    return {"check": f"{op.op} {op.target}", "status": "PASS", "detail": "allowlisted application bucket, ARN and tag match, approved template"}


def new_token() -> str:
    return secrets.token_hex(16)


def tokens_match(a: str | None, b: str | None) -> bool:
    return bool(a and b) and hmac.compare_digest(a, b)


def approval_expiry(ttl_seconds: int) -> datetime:
    return utcnow() + timedelta(seconds=ttl_seconds)


def check_not_expired(expires_at: datetime) -> None:
    if utcnow() > as_utc(expires_at):
        raise SafetyError("approval has expired; re-approve the operation")
