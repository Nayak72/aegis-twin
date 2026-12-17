"""Deterministic tri-state authorization evaluator for the AegisTwin Firebase Spark laboratory.

Canonical decisions:
- ALLOW: Deterministic evaluation confirms the deployed Security Rules / entitlements /
  local Document Service policy permit the requested operation.
- DENY: Deterministic default-deny or explicit restriction blocks the operation.
- UNKNOWN: Unsupported rule construct, missing document/query context, or unavailable
  guardrail visibility prevents a deterministic decision.

Models actual Firebase semantics implemented in `firestore.rules` and `lab/document_service`:
- Default-deny when no allow rule matches.
- Overlapping allow rules combine with OR semantics (one permissive rule grants access).
- Custom claims remain valid inside an already-minted Firebase ID token until expiry
  unless blocked via `session_controls` (`min_auth_time` or `block_elevated_claims`).
- Administrative collections (`lab_users`, `lab_entitlements`, `session_controls`, `lab_configuration`)
  are always denied to non-admin Firebase client identities.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import fnmatch
import re
from typing import Any

from ..schemas import AuthSession, Environment, FirestoreRule, Identity, Resource

ALLOW = "ALLOW"
DENY = "DENY"
UNKNOWN = "UNKNOWN"

ADMIN_ONLY_COLLECTIONS = {"lab_users", "lab_entitlements", "session_controls", "lab_configuration"}

_OP_ALIASES: dict[str, str] = {
    "firestore.documents.get": "get",
    "firestore.documents.list": "list",
    "firestore.documents.create": "create",
    "firestore.documents.update": "update",
    "firestore.documents.delete": "delete",
    "storage.objects.get": "get",
    "storage.objects.list": "list",
    "datastore.entities.get": "get",
    "datastore.entities.list": "list",
    "get": "get",
    "list": "list",
    "create": "create",
    "update": "update",
    "delete": "delete",
    "read": "read",
    "write": "write",
}


@dataclass
class Decision:
    decision: str = DENY  # Strictly one of ALLOW | DENY | UNKNOWN
    reason_code: str = "default_deny_no_matching_rule"
    principal: str = ""
    permission: str = ""
    resource: str = ""
    applicable_roles: list[dict[str, Any]] = field(default_factory=list)
    matched_bindings: list[str] = field(default_factory=list)
    deny_policies_evaluated: list[str] = field(default_factory=list)
    pab_policies_evaluated: list[str] = field(default_factory=list)
    org_constraints_evaluated: list[str] = field(default_factory=list)
    unsupported_conditions: list[str] = field(default_factory=list)
    uncertainty_reasons: list[str] = field(default_factory=list)
    reasoning: list[str] = field(default_factory=list)
    evaluation_basis: str = "actual"  # actual | counterfactual

    @property
    def allowed(self) -> bool:
        return self.decision == ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "reason_code": self.reason_code,
            "principal": self.principal,
            "permission": self.permission,
            "resource": self.resource,
            "applicable_roles": self.applicable_roles,
            "matched_bindings": self.matched_bindings,
            "deny_policies_evaluated": self.deny_policies_evaluated,
            "pab_policies_evaluated": self.pab_policies_evaluated,
            "org_constraints_evaluated": self.org_constraints_evaluated,
            "unsupported_conditions": self.unsupported_conditions,
            "uncertainty_reasons": self.uncertainty_reasons,
            "reasoning": self.reasoning,
            "evaluation_basis": self.evaluation_basis,
        }


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _rule_matches_op(rule: FirestoreRule, op: str) -> bool:
    if op in rule.operations:
        return True
    if op in ("get", "list") and "read" in rule.operations:
        return True
    if op in ("create", "update", "delete") and "write" in rule.operations:
        return True
    return False


def _resolve_resource(env: Environment, resource_id: str | None) -> tuple[Resource | None, str]:
    if not resource_id:
        return None, ""
    res = env.resource(resource_id)
    if res is not None:
        return res, res.collection_name or res.id
    clean = resource_id.strip("/")
    if "/documents/" in clean:
        clean = clean.split("/documents/", 1)[1].strip("/")
    head = clean.split("/", 1)[0]
    for candidate in env.resources:
        if candidate.collection_name == head or candidate.id == head or candidate.resource_name == resource_id:
            return candidate, candidate.collection_name or candidate.id
    return None, head


def _evaluate_rule(
    rule: FirestoreRule,
    ident: Identity,
    claims: dict[str, Any],
    email_verified: bool,
    op: str,
    *,
    object_name: str | None = None,
    query_limit: int | None = None,
    query_where: dict[str, Any] | None = None,
    document_data: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Return ('ALLOW'|'DENY'|'UNKNOWN', reason)."""
    if rule.condition_expression and rule.condition_expression.strip():
        return UNKNOWN, f"Rule {rule.id} contains custom condition '{rule.condition_expression}' outside supported lab ruleset."

    if rule.allow_public:
        return ALLOW, f"Rule {rule.id} allows unauthenticated public access."

    if rule.require_email_verified and not email_verified:
        return DENY, f"Rule {rule.id} requires email_verified == true."

    if rule.require_lab_claim and claims.get("aegistwin_lab") is not True:
        return DENY, f"Rule {rule.id} requires aegistwin_lab == true custom claim."

    if rule.document_id_pattern:
        doc_id = (object_name or "").split("/")[-1]
        if not doc_id and op == "get":
            return UNKNOWN, f"Rule {rule.id} restricts document IDs to '{rule.document_id_pattern}' and no document ID was supplied."
        if doc_id and not (fnmatch.fnmatch(doc_id, rule.document_id_pattern) or re.fullmatch(rule.document_id_pattern, doc_id)):
            return DENY, f"Document '{doc_id}' does not match rule {rule.id} pattern '{rule.document_id_pattern}'."

    if rule.document_owner_field:
        if not document_data or rule.document_owner_field not in document_data:
            return UNKNOWN, f"Rule {rule.id} checks document field '{rule.document_owner_field}', which requires runtime document context."
        if str(document_data.get(rule.document_owner_field)) != ident.uid:
            return DENY, f"Document owner '{document_data.get(rule.document_owner_field)}' != caller UID '{ident.uid}'."

    if rule.query_where_required:
        qw = query_where or {}
        for k, expected in rule.query_where_required.items():
            if qw.get(k) != expected:
                return DENY, f"Query missing required constraint {k} == {expected!r}."

    if rule.query_limit_max is not None and op == "list":
        if query_limit is None:
            return DENY, f"Rule {rule.id} requires explicit query limit <= {rule.query_limit_max} for list."
        if query_limit > rule.query_limit_max:
            return DENY, f"Query limit {query_limit} exceeds rule {rule.id} maximum {rule.query_limit_max}."

    if rule.allowed_uids and ident.uid in rule.allowed_uids:
        return ALLOW, f"UID '{ident.uid}' explicitly allowed by rule {rule.id}."

    ent_match = bool(rule.allowed_entitlement and rule.allowed_entitlement in ident.allowed_collections)
    role_val = str(claims.get("role") or "")
    elevated_val = str(claims.get("elevated_role") or "")
    role_match = bool(
        rule.allowed_roles
        and (role_val in rule.allowed_roles or elevated_val in rule.allowed_roles)
    )

    # Mirror deployed `firestore.rules` semantics accurately (no local token scope grants on Firestore collections):
    # - `customer_records` permits EITHER `entitlementAllows('customer_records')` OR `hasClaimRole('analytics')`.
    # - `reporting_assets` and `sensitive_documents` strictly require the Firestore entitlement document (`entitlementAllows(...)`).
    if rule.collection == "customer_records":
        if ent_match or role_match:
            basis = "entitlement" if ent_match else "claim role"
            return ALLOW, f"Rule {rule.id} grants customer_records access via {basis}."
        return DENY, f"Rule {rule.id} denied: neither customer_records entitlement nor analytics claim present."

    if rule.allowed_entitlement:
        if ent_match:
            return ALLOW, f"Rule {rule.id} grants {rule.collection} access via lab_entitlements[{rule.allowed_entitlement!r}]."
        return DENY, f"Rule {rule.id} requires '{rule.allowed_entitlement}' in lab_entitlements."

    if role_match:
        return ALLOW, f"Rule {rule.id} grants {rule.collection} access via token claims."

    return DENY, f"Rule {rule.id} requirements not satisfied."


def authorize(
    env: Environment,
    principal_id: str,
    permission: str,
    resource_id: str | None = None,
    *,
    object_name: str | None = None,
    target_identity_id: str | None = None,
    now: datetime | None = None,
    token_claims: dict[str, Any] | None = None,
    token_auth_time: int | None = None,
    token_expires_at: datetime | None = None,
    email_verified: bool | None = None,
    query_limit: int | None = None,
    query_where: dict[str, Any] | None = None,
    document_data: dict[str, Any] | None = None,
    session: AuthSession | None = None,
    counterfactual: bool = False,
) -> Decision:
    """Evaluate a Firebase Spark authorization query with tri-state output: ALLOW | DENY | UNKNOWN."""
    basis = "counterfactual" if counterfactual else "actual"
    now_dt = _as_utc(now) or datetime.now(timezone.utc)
    ident = env.identity(principal_id) or env.identity_by_email(principal_id) or env.identity_by_uid(principal_id)
    if ident is None:
        return Decision(
            decision=UNKNOWN,
            reason_code="unknown_principal",
            principal=principal_id,
            permission=permission,
            resource=target_identity_id or resource_id or "",
            uncertainty_reasons=[f"Principal {principal_id!r} was not discovered in Firebase Auth lab inventory."],
            reasoning=[f"Principal {principal_id!r} is absent from the digital twin."],
            evaluation_basis=basis,
        )

    target_identity = env.identity(target_identity_id) if target_identity_id else None
    target_resource, col_name = _resolve_resource(env, resource_id if not target_identity_id else None)
    if resource_id and resource_id.startswith("sa:") and target_identity is None:
        target_identity = env.identity(resource_id[3:])

    target_label = (
        target_identity.id
        if target_identity
        else (target_resource.id if target_resource else (col_name or resource_id or env.project_id))
    )
    dec = Decision(principal=ident.id, permission=permission, resource=target_label, evaluation_basis=basis)

    # Global discovery / ruleset uncertainty
    if env.guardrail_visibility == "unavailable" or env.discovery_status == "failed":
        dec.decision = UNKNOWN
        dec.reason_code = "guardrail_visibility_unavailable"
        dec.uncertainty_reasons = env.authorization_uncertainty() or [
            "Firestore Security Rules or entitlement visibility is unavailable."
        ]
        dec.reasoning.append("Cannot establish deterministic authorization without rules/entitlement state.")
        return dec

    # Resolve token context (session claims vs authoritative identity claims)
    eff_claims = dict(session.claims_snapshot) if session is not None else dict(token_claims if token_claims is not None else ident.custom_claims)
    eff_email_verified = ident.email_verified if email_verified is None else email_verified
    eff_auth_time = session.auth_time if (session is not None and session.auth_time) else token_auth_time
    eff_expires = _as_utc(session.expires_at if session is not None else token_expires_at)

    # 1. Disabled Firebase user check
    if ident.disabled:
        dec.decision = DENY
        dec.reason_code = "disabled_identity"
        dec.deny_policies_evaluated.append(f"firebase_auth:disabled:{ident.id}")
        dec.reasoning.append(f"Firebase user {ident.email} is disabled.")
        return dec

    # 2. Admin-only collections are unconditionally denied to Firebase client requests
    if col_name in ADMIN_ONLY_COLLECTIONS:
        dec.decision = DENY
        dec.reason_code = "admin_collection_denied"
        dec.deny_policies_evaluated.append(f"firestore_rules:admin_deny:{col_name}")
        dec.reasoning.append(f"Collection '{col_name}' is administrative control state and always denied to clients.")
        return dec

    # 3. Token expiry / revoked status check when evaluating a concrete token/session
    if session is not None:
        if session.status == "EXPIRED" or (eff_expires is not None and now_dt >= eff_expires):
            dec.decision = DENY
            dec.reason_code = "token_expired"
            dec.deny_policies_evaluated.append(f"firebase_token:expired:{session.id}")
            dec.reasoning.append(f"Firebase ID token session {session.id} is expired.")
            return dec
        if session.status in ("REVOKED", "CONTAINED"):
            dec.decision = DENY
            dec.reason_code = "session_revoked"
            dec.deny_policies_evaluated.append(f"session_control:status:{session.id}")
            dec.reasoning.append(f"Session {session.id} was restricted ({session.status}).")
            return dec
    elif eff_expires is not None and now_dt >= eff_expires:
        dec.decision = DENY
        dec.reason_code = "token_expired"
        dec.deny_policies_evaluated.append("firebase_token:expired")
        dec.reasoning.append("Firebase ID token has expired.")
        return dec

    # 4. Session controls check (mirrors `isSessionAllowed()` in `firestore.rules`)
    dec.deny_policies_evaluated.append(f"session_controls/{ident.uid or ident.id}")
    if ident.block_elevated_claims and eff_claims.get("elevated_role") is not None:
        dec.decision = DENY
        dec.reason_code = "session_elevated_claims_blocked"
        dec.reasoning.append(
            f"session_controls.block_elevated_claims=true rejects token carrying elevated_role={eff_claims.get('elevated_role')!r}."
        )
        return dec

    if ident.session_min_auth_time > 0:
        if eff_auth_time is not None and eff_auth_time < ident.session_min_auth_time:
            dec.decision = DENY
            dec.reason_code = "session_restricted_min_auth_time"
            dec.reasoning.append(
                f"Token auth_time ({eff_auth_time}) precedes session_controls.min_auth_time ({ident.session_min_auth_time})."
            )
            return dec
        if eff_auth_time is None and int(now_dt.timestamp()) < ident.session_min_auth_time:
            dec.decision = DENY
            dec.reason_code = "session_restricted_min_auth_time"
            dec.reasoning.append("Current time precedes session_controls.min_auth_time.")
            return dec

    # 5. Privilege escalation / residual elevated claim edge evaluation (used by Twin & Attack Analysis)
    if permission in (
        "firebase.auth.assumeElevatedRole",
        "firebase.auth.mintElevatedToken",
        "iam.serviceAccounts.getAccessToken",
        "iam.serviceAccounts.getOpenIdToken",
    ):
        elevated_role = str(eff_claims.get("elevated_role") or "")
        target_match = target_identity is None or target_identity.id == elevated_role
        if elevated_role and target_match and not ident.block_elevated_claims:
            dec.decision = ALLOW
            dec.reason_code = "elevated_custom_claim"
            dec.applicable_roles.append({"role": elevated_role, "via": "custom_claims.elevated_role"})
            dec.matched_bindings.append(f"firebase_auth:{ident.id}:elevated_role={elevated_role}")
            dec.reasoning.append(f"{ident.email} holds custom claim elevated_role={elevated_role!r}.")
            return dec
        dec.decision = DENY
        dec.reason_code = "no_elevated_claim"
        dec.reasoning.append(f"{ident.email} holds no active elevated custom claim.")
        return dec

    # 6. Local Document Service authorization evaluation
    if (target_resource and target_resource.type == "LOCAL_DOCUMENT_SERVICE") or permission.startswith("document_service.") or permission == "run.routes.invoke":
        ds_policy = env.document_service_policy
        dec.pab_policies_evaluated.append("local_document_service_policy")
        if ds_policy.require_firebase_id_token and eff_claims.get("aegistwin_lab") is not True:
            dec.decision = DENY
            dec.reason_code = "document_service_missing_lab_token"
            dec.reasoning.append("Document Service requires verified Firebase lab ID token.")
            return dec
        revoked_before = ds_policy.revoked_before_by_uid.get(ident.uid, 0)
        if revoked_before and eff_auth_time is not None and eff_auth_time < revoked_before:
            dec.decision = DENY
            dec.reason_code = "document_service_session_revoked"
            dec.reasoning.append("Token rejected by Document Service session revocation watermark.")
            return dec

        scopes = eff_claims.get("scopes") or []
        role_val = str(eff_claims.get("role") or "")
        has_caller_claim = (
            (role_val in ds_policy.allowed_roles)
            or (ds_policy.required_scope and ds_policy.required_scope in scopes)
        )
        # Authoritative Document Service access is gated by lab_entitlements.document_service_invoke;
        # revoking document_service_invoke immediately denies future requests even for callers carrying caller claims.
        if ident.document_service_invoke:
            dec.decision = ALLOW
            dec.reason_code = "document_service_entitlement_allowed"
            dec.matched_bindings.append(f"lab_entitlements:{ident.id}:document_service_invoke")
            dec.applicable_roles.append(
                {
                    "role": role_val or "document_service_invoke",
                    "via": "lab_entitlements.document_service_invoke"
                    if has_caller_claim
                    else "lab_entitlements.document_service_invoke (excessive)",
                }
            )
            dec.reasoning.append(
                f"Local Document Service authorizes {ident.email} via lab_entitlements.document_service_invoke."
            )
            return dec

        dec.decision = DENY
        dec.reason_code = "document_service_unauthorized"
        dec.reasoning.append(
            f"Local Document Service denied {ident.email}: lab_entitlements.document_service_invoke is false."
        )
        return dec

    # 7. Cloud Firestore Security Rules evaluation
    if target_resource is None and not col_name:
        dec.decision = UNKNOWN
        dec.reason_code = "unknown_resource"
        dec.uncertainty_reasons.append(f"Resource {resource_id!r} was not found in the Firebase digital twin.")
        dec.reasoning.append(f"Target resource {resource_id!r} is unknown.")
        return dec

    op = _OP_ALIASES.get(permission, permission)
    rules_policy = env.security_rules
    matching_rules = [
        r for r in rules_policy.rules
        if r.collection in (col_name, "*") and _rule_matches_op(r, op)
    ]

    dec.org_constraints_evaluated.append(f"firestore_rules:{rules_policy.ruleset_name or 'default'}")
    deny_reasons: list[str] = []
    unknown_reasons: list[str] = []

    for rule in matching_rules:
        outcome, reason = _evaluate_rule(
            rule,
            ident,
            eff_claims,
            eff_email_verified,
            op,
            object_name=object_name,
            query_limit=query_limit,
            query_where=query_where,
            document_data=document_data,
        )
        if outcome == ALLOW:
            dec.decision = ALLOW
            dec.reason_code = "firestore_rule_allow"
            dec.matched_bindings.append(f"rule:{rule.id}")
            dec.applicable_roles.append(
                {
                    "rule": rule.id,
                    "collection": rule.collection,
                    "entitlement": rule.allowed_entitlement,
                    "claims_role": eff_claims.get("elevated_role") or eff_claims.get("role"),
                }
            )
            dec.reasoning.append(reason)
            return dec
        if outcome == UNKNOWN:
            dec.unsupported_conditions.append(rule.condition_expression or rule.id)
            unknown_reasons.append(reason)
        else:
            deny_reasons.append(reason)

    if unknown_reasons or rules_policy.unparsed_statements:
        dec.decision = UNKNOWN
        dec.reason_code = "unsupported_firestore_rule"
        dec.uncertainty_reasons = unknown_reasons + [
            f"Unparsed Security Rules statement: {st}" for st in rules_policy.unparsed_statements
        ]
        dec.reasoning.extend(dec.uncertainty_reasons)
        return dec

    dec.decision = DENY
    dec.reason_code = "default_deny_no_matching_rule" if not deny_reasons else "firestore_rule_requirements_unmet"
    dec.reasoning.extend(deny_reasons or [f"No Firestore Security Rule allows {op} on '{col_name}' for {ident.email}."])
    return dec


def authorize_any(
    env: Environment,
    principal_id: str,
    permission: str,
    resource_id: str,
    *,
    object_names: list[str] | None = None,
    now: datetime | None = None,
    session: AuthSession | None = None,
) -> Decision:
    """Evaluate across object/document targets in a Firestore collection:
    ALLOW if any is ALLOW; else UNKNOWN if any is UNKNOWN; else DENY.
    """
    res = env.resource(resource_id)
    targets = object_names or ([d for d in res.document_ids] if (res and res.document_ids) else [None])
    first_unknown: Decision | None = None
    last_deny: Decision | None = None
    for obj in targets:
        d = authorize(env, principal_id, permission, resource_id, object_name=obj, now=now, session=session)
        if d.decision == ALLOW:
            return d
        if d.decision == UNKNOWN and first_unknown is None:
            first_unknown = d
        last_deny = d
    return first_unknown or last_deny or authorize(env, principal_id, permission, resource_id, now=now, session=session)
