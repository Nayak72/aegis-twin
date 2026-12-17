"""Fail-closed safety gate for every Firebase Spark mutation, remediation, rollback, and reset."""
from __future__ import annotations

from datetime import datetime, timedelta
import secrets

from ..schemas import ChangeOp, Environment
from .lab_model import (
    IDENTITY_IDS,
    PROTECTED_IDENTITIES,
    REMEDIABLE_IDENTITIES,
    REMEDIABLE_RESOURCES,
    LabMap,
    approved_identities_baseline,
    approved_security_rules,
    utcnow,
)

ADMIN_COLLECTIONS = {"lab_users", "lab_entitlements", "session_controls", "lab_configuration"}
ALLOWED_COLLECTIONS = {"reporting_assets", "sensitive_documents", "customer_records"}


class SafetyError(PermissionError):
    """Operation rejected by the safety gate."""


def validate_project(adapter) -> dict:
    """Live-mutation gate: verify dedicated Spark project identity & operator authorization."""
    allowed_pid = adapter.allowed_project()
    validate_op = getattr(adapter, "validate_operator", None)
    if validate_op is not None:
        result = validate_op()
        if result.get("status") != "PASS":
            raise SafetyError(f"Firebase operator verification failed: {result.get('detail')}")
        return {
            "check": "project",
            "status": "PASS",
            "detail": result.get("detail", ""),
            "principal": result.get("principal", ""),
        }
    try:
        actual = adapter.caller_project()
    except Exception as exc:  # noqa: BLE001
        raise SafetyError(f"cannot verify active Firebase project: {type(exc).__name__}") from exc
    if not allowed_pid or actual != allowed_pid:
        raise SafetyError(f"project {actual} is not the dedicated AegisTwin lab project {allowed_pid}")
    return {"check": "project", "status": "PASS", "detail": f"Firebase Spark project {actual} verified"}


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
    approved_ident = approved_identities_baseline(lab)
    approved_rules = approved_security_rules(lab)
    approved_rule_dump = [r.model_dump(mode="json") for r in sorted(approved_rules.rules, key=lambda r: r.id)]

    for op in ops:
        # 1. Enforce dedicated Firebase project scope
        if op.resource_name and env.project_id not in op.resource_name:
            raise SafetyError(f"resource {op.resource_name} is outside configured Firebase project {env.project_id}")

        # 2. Ruleset guardrails: never allow public access or wildcard grants
        if op.target_type == "firestore_rules" or op.op in ("add_firestore_rule_grant", "remove_firestore_rule_grant", "restore_firestore_rules"):
            if op.op == "add_firestore_rule_grant":
                if op.rule is None:
                    raise SafetyError("add_firestore_rule_grant requires rule payload")
                if op.rule.allow_public or op.rule.collection in ("*", "**", "{document=**}"):
                    raise SafetyError("public or wildcard Firestore Security Rules grants are strictly forbidden")
                if op.rule.collection in ADMIN_COLLECTIONS:
                    raise SafetyError("client Security Rules may never expose administrative lab collections")
                if kind == "remediation":
                    raise SafetyError("remediation must not add new Firestore Security Rules allow grants")
                checks.append({"check": f"{op.op} {op.rule.id}", "status": "PASS", "detail": "bounded collection rule"})
                continue

            if op.op == "restore_firestore_rules":
                proposed = [r.model_dump(mode="json") for r in sorted(op.rules or [], key=lambda r: r.id)]
                if kind == "reset" and proposed != approved_rule_dump:
                    raise SafetyError("reset may only deploy the exact approved baseline Security Ruleset")
                for r in op.rules or []:
                    if r.allow_public or r.collection in ("*", "**"):
                        raise SafetyError("Security Rules restoration rejected due to public/wildcard rule")
                checks.append({"check": "restore_firestore_rules", "status": "PASS", "detail": "default-deny ruleset verified"})
                continue

            checks.append({"check": f"{op.op}", "status": "PASS", "detail": "Security Rules cleanup"})
            continue

        if op.target_type == "document_service" or op.op == "restore_document_service_policy":
            checks.append({"check": "restore_document_service_policy", "status": "PASS", "detail": "local Document Service policy"})
            continue

        # 3. Identity allowlist & protected identity guard
        if op.target not in IDENTITY_IDS:
            raise SafetyError(f"identity {op.target!r} is outside the synthetic Firebase lab identity allowlist")
        ident = env.identity(op.target)
        if ident is None:
            raise SafetyError(f"identity {op.target!r} not present in environment")

        if op.target in PROTECTED_IDENTITIES or ident.protected:
            # Protected identities (`controller`, `document`) may only be restored to baseline during reset/rollback if drifted, never disabled/elevated
            if kind in ("scenario", "remediation"):
                raise SafetyError(f"protected identity {op.target!r} cannot be modified during {kind}")
            if op.op == "set_firebase_user_enabled" and op.enabled is not True:
                raise SafetyError(f"protected identity {op.target!r} cannot be disabled")

        # Specific operation checks
        if op.op == "set_firebase_user_enabled":
            if op.target not in REMEDIABLE_IDENTITIES:
                raise SafetyError(f"{op.target} is protected and cannot be disabled/enabled")
            if kind == "remediation" and op.enabled is not False:
                raise SafetyError("remediation may only disable an eligible controlled identity, never enable it")
            checks.append({"check": f"set_firebase_user_enabled {op.target}", "status": "PASS", "detail": ident.email})

        elif op.op == "grant_collection_entitlement":
            if not op.collection or op.collection not in ALLOWED_COLLECTIONS:
                raise SafetyError(f"collection {op.collection!r} is not an allowed synthetic lab collection")
            if kind == "remediation":
                raise SafetyError("remediation may not grant new collection entitlements")
            checks.append({"check": f"grant_collection_entitlement {op.target}:{op.collection}", "status": "PASS", "detail": ident.email})

        elif op.op == "revoke_collection_entitlement":
            if not op.collection or op.collection not in ALLOWED_COLLECTIONS:
                raise SafetyError(f"collection {op.collection!r} is outside remediable lab collections")
            checks.append({"check": f"revoke_collection_entitlement {op.target}:{op.collection}", "status": "PASS", "detail": ident.email})

        elif op.op == "grant_firebase_claim":
            if op.claim_key not in ("elevated_role", "role", "aegistwin_lab", "scopes"):
                raise SafetyError(f"unsupported Firebase custom claim '{op.claim_key}'")
            if kind == "remediation":
                raise SafetyError("remediation must not grant elevated Firebase custom claims")
            checks.append({"check": f"grant_firebase_claim {op.target}:{op.claim_key}", "status": "PASS", "detail": ident.email})

        elif op.op == "revoke_firebase_claim":
            if not op.claim_key:
                raise SafetyError("revoke_firebase_claim requires claim_key")
            checks.append({"check": f"revoke_firebase_claim {op.target}:{op.claim_key}", "status": "PASS", "detail": ident.email})

        elif op.op in ("restrict_firebase_sessions", "clear_session_restrictions"):
            if op.op == "clear_session_restrictions" and kind == "remediation":
                raise SafetyError("remediation may not clear active session restrictions")
            checks.append({"check": f"{op.op} {op.target}", "status": "PASS", "detail": ident.email})

        elif op.op in ("grant_document_service_access", "revoke_document_service_access"):
            if op.op == "grant_document_service_access" and kind == "remediation":
                raise SafetyError("remediation may not grant unauthorized Document Service invocation access")
            checks.append({"check": f"{op.op} {op.target}", "status": "PASS", "detail": ident.email})

        elif op.op == "restore_user_entitlements":
            base = approved_ident[op.target]
            if op.target in PROTECTED_IDENTITIES and kind == "reset":
                if op.allowed_collections != base["allowed_collections"] or bool(op.enabled) is False:
                    raise SafetyError(f"protected identity {op.target} can only be restored cleanly to approved baseline")
            checks.append({"check": f"restore_user_entitlements {op.target}", "status": "PASS", "detail": ident.email})

        elif op.op == "restore_firebase_claims":
            checks.append({"check": f"restore_firebase_claims {op.target}", "status": "PASS", "detail": ident.email})

        else:
            raise SafetyError(f"unsupported ChangeOp '{op.op}'")

    # Unused kwargs preserved for caller compatibility
    _ = allowed_snapshots
    _ = REMEDIABLE_RESOURCES
    return checks


def new_token() -> str:
    return secrets.token_urlsafe(24)


def tokens_match(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return secrets.compare_digest(a, b)


def approval_expiry(ttl_seconds: int) -> datetime:
    return utcnow() + timedelta(seconds=ttl_seconds)


def check_not_expired(expires_at: datetime) -> None:
    if utcnow() > expires_at:
        raise SafetyError("Approval token has expired; preview a fresh plan before applying changes.")
