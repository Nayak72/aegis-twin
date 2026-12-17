"""Firebase Spark change operations: apply to environment copies, snapshot before/after, compute inverses and revisions."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from ..schemas import ChangeOp, Environment
from .lab_model import (
    IDENTITY_IDS,
    LabMap,
    approved_document_service_policy,
    approved_identities_baseline,
    approved_security_rules,
)


class ChangeError(ValueError):
    pass


def results_match_operations(ops: list[ChangeOp], results, expected_status: str = "applied") -> bool:
    """Every ordered operation must have one matching adapter result with the expected status."""
    return (
        isinstance(results, list)
        and len(results) == len(ops)
        and all(
            isinstance(result, dict)
            and result.get("status") == expected_status
            and result.get("op") == op.op
            and result.get("target") == op.target
            for op, result in zip(ops, results)
        )
    )


REVISION_EXCLUDE_IDENTITY = {"last_used", "tokens_valid_after"}


def revision_payload(env: Environment) -> dict[str, Any]:
    return {
        "provider": env.provider,
        "project_id": env.project_id,
        "project_number": env.project_number,
        "firestore_database": env.firestore_database,
        "region": env.region,
        "discovery_complete": env.discovery_complete,
        "guardrail_visibility": env.guardrail_visibility,
        "resources": [r.model_dump(mode="json", exclude={"warnings"}) for r in sorted(env.resources, key=lambda r: r.id)],
        "services": [s.model_dump(mode="json") for s in sorted(env.services, key=lambda s: s.id)],
        "identities": [
            {
                **{
                    k: v
                    for k, v in i.model_dump(mode="json").items()
                    if k not in REVISION_EXCLUDE_IDENTITY
                },
                "allowed_collections": sorted(set(i.allowed_collections or [])),
                "custom_claims": dict(sorted((i.custom_claims or {}).items())),
            }
            for i in sorted(env.identities, key=lambda item: item.id)
        ],
        "security_rules": {
            "ruleset_name": env.security_rules.ruleset_name,
            "rules_version": env.security_rules.rules_version,
            "default_deny": env.security_rules.default_deny,
            "rules": [r.model_dump(mode="json") for r in sorted(env.security_rules.rules, key=lambda r: r.id)],
            "unparsed_statements": sorted(env.security_rules.unparsed_statements),
        },
        "document_service_policy": {
            "require_firebase_id_token": env.document_service_policy.require_firebase_id_token,
            "allowed_roles": sorted(env.document_service_policy.allowed_roles),
            "required_scope": env.document_service_policy.required_scope,
            "revoked_before_by_uid": dict(sorted(env.document_service_policy.revoked_before_by_uid.items())),
            "runtime_identity": env.document_service_policy.runtime_identity,
        },
    }


def environment_revision(env: Environment) -> str:
    encoded = json.dumps(revision_payload(env), sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()[:16]


def _find_identity(env: Environment, logical_id: str):
    ident = env.identity(logical_id)
    if ident is None:
        raise ChangeError(f"Unknown Firebase lab identity '{logical_id}'")
    return ident


def _bump_etag(etag: str) -> str:
    if not etag:
        return "rev-1"
    if etag.startswith("rev-") and etag[4:].isdigit():
        return f"rev-{int(etag[4:]) + 1}"
    return f"{etag}+1"


def apply_ops(env: Environment, ops: list[ChangeOp]) -> Environment:
    """Return a deep copy of env with ops applied atomically on the copy."""
    nxt = env.model_copy(deep=True)
    for op in ops:
        if op.op == "grant_collection_entitlement":
            ident = _find_identity(nxt, op.target)
            if not op.collection:
                raise ChangeError("grant_collection_entitlement requires collection")
            if op.collection not in ident.allowed_collections:
                ident.allowed_collections = sorted({*ident.allowed_collections, op.collection})

        elif op.op == "revoke_collection_entitlement":
            ident = _find_identity(nxt, op.target)
            if not op.collection:
                raise ChangeError("revoke_collection_entitlement requires collection")
            ident.allowed_collections = [c for c in ident.allowed_collections if c != op.collection]

        elif op.op == "restore_user_entitlements":
            ident = _find_identity(nxt, op.target)
            if op.allowed_collections is not None:
                ident.allowed_collections = list(op.allowed_collections)
            if op.document_service_invoke is not None:
                ident.document_service_invoke = bool(op.document_service_invoke)
            if op.enabled is not None:
                ident.disabled = not bool(op.enabled)

        elif op.op == "grant_firebase_claim":
            ident = _find_identity(nxt, op.target)
            if not op.claim_key:
                raise ChangeError("grant_firebase_claim requires claim_key")
            claims = dict(ident.custom_claims)
            claims[op.claim_key] = op.claim_value if op.claim_value is not None else op.role
            ident.custom_claims = claims

        elif op.op == "revoke_firebase_claim":
            ident = _find_identity(nxt, op.target)
            if not op.claim_key:
                raise ChangeError("revoke_firebase_claim requires claim_key")
            claims = dict(ident.custom_claims)
            claims.pop(op.claim_key, None)
            ident.custom_claims = claims

        elif op.op == "restore_firebase_claims":
            ident = _find_identity(nxt, op.target)
            ident.custom_claims = dict(op.claims or {})

        elif op.op == "set_firebase_user_enabled":
            ident = _find_identity(nxt, op.target)
            if op.enabled is None:
                raise ChangeError("set_firebase_user_enabled requires enabled")
            ident.disabled = not bool(op.enabled)

        elif op.op == "restrict_firebase_sessions":
            ident = _find_identity(nxt, op.target)
            if op.min_auth_time is not None:
                ident.session_min_auth_time = max(int(ident.session_min_auth_time or 0), int(op.min_auth_time))
            if op.block_elevated_claims is not None:
                ident.block_elevated_claims = bool(op.block_elevated_claims)
            if ident.uid and op.min_auth_time:
                nxt.document_service_policy.revoked_before_by_uid[ident.uid] = max(
                    int(nxt.document_service_policy.revoked_before_by_uid.get(ident.uid, 0)),
                    int(op.min_auth_time),
                )

        elif op.op == "clear_session_restrictions":
            ident = _find_identity(nxt, op.target)
            ident.session_min_auth_time = 0
            ident.block_elevated_claims = False
            if ident.uid and ident.uid in nxt.document_service_policy.revoked_before_by_uid:
                nxt.document_service_policy.revoked_before_by_uid.pop(ident.uid, None)

        elif op.op == "grant_document_service_access":
            ident = _find_identity(nxt, op.target)
            ident.document_service_invoke = True

        elif op.op == "revoke_document_service_access":
            ident = _find_identity(nxt, op.target)
            ident.document_service_invoke = False

        elif op.op == "add_firestore_rule_grant":
            if op.rule is None:
                raise ChangeError("add_firestore_rule_grant requires rule")
            existing = [r for r in nxt.security_rules.rules if r.id != op.rule.id]
            existing.append(op.rule.model_copy(deep=True))
            nxt.security_rules.rules = existing
            nxt.security_rules.etag = _bump_etag(nxt.security_rules.etag)

        elif op.op == "remove_firestore_rule_grant":
            rule_id = op.rule_id or (op.rule.id if op.rule else None)
            if not rule_id:
                raise ChangeError("remove_firestore_rule_grant requires rule_id")
            nxt.security_rules.rules = [r for r in nxt.security_rules.rules if r.id != rule_id]
            nxt.security_rules.etag = _bump_etag(nxt.security_rules.etag)

        elif op.op == "restore_firestore_rules":
            nxt.security_rules.rules = [r.model_copy(deep=True) for r in (op.rules or [])]
            nxt.security_rules.etag = _bump_etag(nxt.security_rules.etag)

        elif op.op == "restore_document_service_policy":
            nxt.document_service_policy.revoked_before_by_uid = {}
            nxt.document_service_policy.etag = _bump_etag(nxt.document_service_policy.etag)

        else:
            raise ChangeError(f"Unsupported Firebase ChangeOp '{op.op}'")

    return nxt


def snapshot_targets(env: Environment, ops: list[ChangeOp]) -> dict[str, Any]:
    """Capture minimal before-state for touched identities, security rules, and doc service policy."""
    ident_snap: dict[str, dict[str, Any]] = {}
    include_rules = False
    include_doc_svc = False

    for op in ops:
        if op.op in ("add_firestore_rule_grant", "remove_firestore_rule_grant", "restore_firestore_rules"):
            include_rules = True
        elif op.op == "restore_document_service_policy":
            include_doc_svc = True
        else:
            ident = env.identity(op.target)
            if ident is not None and ident.id not in ident_snap:
                ident_snap[ident.id] = {
                    "resource_name": ident.resource_name,
                    "disabled": ident.disabled,
                    "custom_claims": dict(ident.custom_claims),
                    "allowed_collections": list(ident.allowed_collections),
                    "document_service_invoke": ident.document_service_invoke,
                    "session_min_auth_time": ident.session_min_auth_time,
                    "block_elevated_claims": ident.block_elevated_claims,
                }

    snap: dict[str, Any] = {
        "project_id": env.project_id,
        "identities": ident_snap,
    }
    if include_rules:
        snap["security_rules"] = env.security_rules.model_dump(mode="json")
    if include_doc_svc:
        snap["document_service_policy"] = env.document_service_policy.model_dump(mode="json")
    return snap


def inverse_ops(snapshot: dict[str, Any]) -> list[ChangeOp]:
    """Build exact rollback operations from a `snapshot_targets` payload."""
    ops: list[ChangeOp] = []
    for logical, state in (snapshot.get("identities") or {}).items():
        res_name = state.get("resource_name", "")
        ops.append(
            ChangeOp(
                op="restore_user_entitlements",
                target=logical,
                target_type="lab_entitlements",
                resource_name=res_name,
                allowed_collections=list(state.get("allowed_collections") or []),
                document_service_invoke=bool(state.get("document_service_invoke", False)),
                enabled=not bool(state.get("disabled", False)),
                description=f"Restore entitlements & account state for {logical}",
            )
        )
        ops.append(
            ChangeOp(
                op="restore_firebase_claims",
                target=logical,
                target_type="firebase_user",
                resource_name=res_name,
                claims=dict(state.get("custom_claims") or {}),
                description=f"Restore custom claims for {logical}",
            )
        )
        min_auth = int(state.get("session_min_auth_time") or 0)
        block_elev = bool(state.get("block_elevated_claims", False))
        if min_auth > 0 or block_elev:
            ops.append(
                ChangeOp(
                    op="restrict_firebase_sessions",
                    target=logical,
                    target_type="session_controls",
                    resource_name=res_name,
                    min_auth_time=min_auth,
                    block_elevated_claims=block_elev,
                    description=f"Restore session restrictions for {logical}",
                )
            )
        else:
            ops.append(
                ChangeOp(
                    op="clear_session_restrictions",
                    target=logical,
                    target_type="session_controls",
                    resource_name=res_name,
                    description=f"Clear session restrictions for {logical}",
                )
            )

    if "security_rules" in snapshot:
        sr = snapshot["security_rules"] or {}
        ops.append(
            ChangeOp(
                op="restore_firestore_rules",
                target="security-rules",
                target_type="firestore_rules",
                rules=list(sr.get("rules") or []),
                description="Restore Firestore Security Ruleset snapshot",
            )
        )
    if "document_service_policy" in snapshot:
        ops.append(
            ChangeOp(
                op="restore_document_service_policy",
                target="document-service",
                target_type="document_service",
                description="Restore local Document Service policy snapshot",
            )
        )
    return ops


def restore_baseline_ops(
    current: Environment,
    lab: LabMap,
    *,
    preserve_session_protection: bool = False,
) -> list[ChangeOp]:
    """Compute minimal delta operations to restore `current` to the approved Firebase Spark baseline."""
    approved = approved_identities_baseline(lab)
    approved_rules = approved_security_rules(lab)
    ops: list[ChangeOp] = []

    for logical in IDENTITY_IDS:
        cur = current.identity(logical)
        target = approved.get(logical)
        if cur is None or target is None:
            continue

        cur_cols = sorted(set(cur.allowed_collections or []))
        base_cols = sorted(set(target["allowed_collections"]))
        cur_inv = bool(cur.document_service_invoke)
        base_inv = bool(target["document_service_invoke"])
        cur_dis = bool(cur.disabled)
        base_dis = bool(target["disabled"])

        if cur_cols != base_cols or cur_inv != base_inv or cur_dis != base_dis:
            ops.append(
                ChangeOp(
                    op="restore_user_entitlements",
                    target=logical,
                    target_type="lab_entitlements",
                    resource_name=cur.resource_name,
                    allowed_collections=list(target["allowed_collections"]),
                    document_service_invoke=base_inv,
                    enabled=not base_dis,
                    expected_previous={
                        "allowed_collections": cur_cols,
                        "document_service_invoke": cur_inv,
                        "disabled": cur_dis,
                    },
                    proposed_new={
                        "allowed_collections": base_cols,
                        "document_service_invoke": base_inv,
                        "disabled": base_dis,
                    },
                    description=f"Restore baseline entitlements & account status for {cur.email}",
                )
            )

        if dict(cur.custom_claims or {}) != dict(target["custom_claims"]):
            ops.append(
                ChangeOp(
                    op="restore_firebase_claims",
                    target=logical,
                    target_type="firebase_user",
                    resource_name=cur.resource_name,
                    claims=dict(target["custom_claims"]),
                    expected_previous=dict(cur.custom_claims),
                    proposed_new=dict(target["custom_claims"]),
                    description=f"Restore baseline Firebase custom claims for {cur.email}",
                )
            )

        if not preserve_session_protection and (int(cur.session_min_auth_time or 0) > 0 or cur.block_elevated_claims):
            ops.append(
                ChangeOp(
                    op="clear_session_restrictions",
                    target=logical,
                    target_type="session_controls",
                    resource_name=cur.resource_name,
                    expected_previous={
                        "session_min_auth_time": cur.session_min_auth_time,
                        "block_elevated_claims": cur.block_elevated_claims,
                    },
                    proposed_new={"session_min_auth_time": 0, "block_elevated_claims": False},
                    description=f"Clear temporary session restrictions for {cur.email}",
                )
            )

    cur_rules_dump = [r.model_dump(mode="json") for r in sorted(current.security_rules.rules, key=lambda r: r.id)]
    base_rules_dump = [r.model_dump(mode="json") for r in sorted(approved_rules.rules, key=lambda r: r.id)]
    if cur_rules_dump != base_rules_dump or current.security_rules.unparsed_statements:
        ops.append(
            ChangeOp(
                op="restore_firestore_rules",
                target="security-rules",
                target_type="firestore_rules",
                rules=approved_rules.rules,
                description="Restore approved default-deny Firestore Security Rules",
            )
        )

    if not preserve_session_protection and current.document_service_policy.revoked_before_by_uid:
        ops.append(
            ChangeOp(
                op="restore_document_service_policy",
                target="document-service",
                target_type="document_service",
                description="Clear stale Document Service revocation watermarks",
            )
        )

    return ops


def clear_session_protection_ops(env: Environment) -> list[ChangeOp]:
    ops: list[ChangeOp] = []
    for ident in env.identities:
        if int(ident.session_min_auth_time or 0) > 0 or ident.block_elevated_claims:
            ops.append(
                ChangeOp(
                    op="clear_session_restrictions",
                    target=ident.id,
                    target_type="session_controls",
                    resource_name=ident.resource_name,
                    description=f"Clear session restrictions for {ident.email}",
                )
            )
    if env.document_service_policy.revoked_before_by_uid:
        ops.append(
            ChangeOp(
                op="restore_document_service_policy",
                target="document-service",
                target_type="document_service",
                description="Clear Document Service session revocation entries",
            )
        )
    return ops


def describe_op(op: ChangeOp, env: Environment) -> dict[str, Any]:
    ident = env.identity(op.target)
    return {
        "op": op.op,
        "target": op.target,
        "target_type": op.target_type,
        "target_email": ident.email if ident else "",
        "collection": op.collection,
        "claim_key": op.claim_key,
        "claim_value": op.claim_value,
        "role": op.role,
        "enabled": op.enabled,
        "min_auth_time": op.min_auth_time,
        "block_elevated_claims": op.block_elevated_claims,
        "expected_previous": op.expected_previous,
        "proposed_new": op.proposed_new,
        "service_impact": list(op.service_impact),
        "description": op.description,
    }
