"""Restricted IAM policy evaluator for the lab policy patterns.

Supported: Effect / Action / Resource with '*' and '?' wildcards, explicit Deny
overriding Allow, same-account trust policies, and the single condition used by
AWS session revocation (DateLessThan aws:TokenIssueTime).

Anything else (NotAction, NotResource, other Conditions, Principal in identity
policies, ...) is reported as UNKNOWN - never assumed safe.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any, Iterable

from ..schemas import Identity, Policy

ALLOW, DENY, IMPLICIT_DENY, UNKNOWN = "ALLOW", "DENY", "IMPLICIT_DENY", "UNKNOWN"
SUPPORTED_KEYS = {"Sid", "Effect", "Action", "Resource", "Condition"}


def as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _action_match(patterns: Iterable[str], action: str) -> bool:
    return any(fnmatchcase(action.lower(), p.lower()) for p in patterns)


def _resource_match(patterns: Iterable[str], resource: str) -> bool:
    return any(fnmatchcase(resource, p) for p in patterns)


@dataclass
class Decision:
    result: str
    allow_refs: list[str] = field(default_factory=list)
    deny_refs: list[str] = field(default_factory=list)
    unknown_refs: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.result == ALLOW


def _condition_state(condition: dict, context: dict) -> str:
    """Return 'true', 'false' or 'unknown' for a statement Condition block (all operators AND-ed).

    Supported keys:
      DateLessThan aws:TokenIssueTime  - AWS session revocation pattern
      Bool aws:SecureTransport         - AegisTwin and the AWS SDKs always use TLS (context secure_transport=True)
    """
    if not condition:
        return "true"
    results = []
    for operator, block in condition.items():
        if not isinstance(block, dict):
            return "unknown"
        for key, value in block.items():
            if operator == "DateLessThan" and key == "aws:TokenIssueTime":
                limit = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
                issued = context.get("token_issue_time")
                # None: long-term credentials or a session issued in the future (new assumption)
                results.append(issued is not None and issued < limit)
            elif operator == "Bool" and key == "aws:SecureTransport":
                wanted = [str(v).lower() == "true" for v in as_list(value)]
                results.append(context.get("secure_transport", True) in wanted)
            else:
                return "unknown"
    return "true" if all(results) else "false"


def statement_ref(policy: Policy, idx: int, stmt: dict) -> str:
    return f"{policy.name}#{stmt.get('Sid') or idx}"


def evaluate(policies: list[Policy], action: str, resource: str, context: dict | None = None) -> Decision:
    context = context or {}
    d = Decision(IMPLICIT_DENY)
    for policy in policies:
        for idx, stmt in enumerate(as_list(policy.document.get("Statement"))):
            ref = statement_ref(policy, idx, stmt)
            unsupported = set(stmt) - SUPPORTED_KEYS
            if unsupported:
                actions = as_list(stmt.get("Action")) or ["*"]
                if _action_match(actions, action) or "NotAction" in stmt:
                    d.unknown_refs.append(ref)
                continue
            if not _action_match(as_list(stmt.get("Action")), action):
                continue
            if not _resource_match(as_list(stmt.get("Resource")), resource):
                continue
            cond = _condition_state(stmt.get("Condition") or {}, context)
            if cond == "false":
                continue
            if cond == "unknown":
                d.unknown_refs.append(ref)
                continue
            (d.deny_refs if stmt.get("Effect") == "Deny" else d.allow_refs).append(ref)
    if d.deny_refs:
        d.result = DENY
    elif d.unknown_refs:
        d.result = UNKNOWN
    elif d.allow_refs:
        d.result = ALLOW
    return d


def evaluate_any(policies: list[Policy], action: str, resources: list[str], context: dict | None = None) -> tuple[str, list[str], list[str]]:
    """Best result across resources: ALLOW if any allowed; else UNKNOWN if any unknown."""
    allowed, refs, unknown = [], [], False
    for r in resources:
        d = evaluate(policies, action, r, context)
        if d.allowed:
            allowed.append(r)
            refs.extend(d.allow_refs)
        elif d.result == UNKNOWN:
            unknown = True
            refs.extend(d.unknown_refs)
    if allowed:
        return ALLOW, sorted(set(refs)), allowed
    return (UNKNOWN if unknown else IMPLICIT_DENY), sorted(set(refs)), []


def evaluate_all(policies: list[Policy], action: str, resources: list[str], context: dict | None = None) -> str:
    """ALLOW only if every resource is allowed (used for legitimate dependency checks)."""
    results = {evaluate(policies, action, r, context).result for r in resources}
    if results == {ALLOW}:
        return ALLOW
    if DENY in results or IMPLICIT_DENY in results:
        return DENY
    return UNKNOWN


def trust_allows(role: Identity, caller_arn: str, account_id: str) -> str:
    """Does the role trust policy allow this same-account IAM principal to assume it?"""
    if not role.trust_policy:
        return IMPLICIT_DENY
    allowed, unknown = False, False
    for stmt in as_list(role.trust_policy.get("Statement")):
        if not _action_match(as_list(stmt.get("Action")), "sts:AssumeRole"):
            continue
        principal = stmt.get("Principal")
        if stmt.get("Condition") or set(stmt) - {"Sid", "Effect", "Action", "Principal"}:
            unknown = True
            continue
        if principal == "*" or (isinstance(principal, dict) and "*" in as_list(principal.get("AWS"))):
            unknown = True  # public/wildcard trust is outside the supported lab model
            continue
        aws = as_list(principal.get("AWS")) if isinstance(principal, dict) else []
        matches = caller_arn in aws or f"arn:aws:iam::{account_id}:root" in aws or account_id in aws
        if not matches:
            continue
        if stmt.get("Effect") == "Deny":
            return DENY
        allowed = True
    if allowed:
        return ALLOW
    return UNKNOWN if unknown else IMPLICIT_DENY


def unsupported_policy_warnings(identity: Identity, account_id: str) -> list[str]:
    warnings = []
    for p in identity.policies + ([identity.permissions_boundary] if identity.permissions_boundary else []):
        for idx, stmt in enumerate(as_list(p.document.get("Statement"))):
            extra = set(stmt) - SUPPORTED_KEYS
            if extra:
                warnings.append(f"{identity.id}: {statement_ref(p, idx, stmt)} uses unsupported elements {sorted(extra)} (treated as UNKNOWN)")
            if stmt.get("Condition") and _condition_state(stmt["Condition"], {}) == "unknown":
                warnings.append(f"{identity.id}: {statement_ref(p, idx, stmt)} uses an unsupported Condition (treated as UNKNOWN)")
        if p.kind == "managed":
            warnings.append(f"{identity.id}: managed policy {p.name} is evaluated but cannot be restored by remediation")
    for stmt in as_list((identity.trust_policy or {}).get("Statement")):
        for a in as_list((stmt.get("Principal") or {}).get("AWS") if isinstance(stmt.get("Principal"), dict) else []):
            if account_id not in a:
                warnings.append(f"{identity.id}: cross-account trust principal {a} is outside the supported model")
    return warnings


# ------------------------------------------------------------------------------------------------
# Principal-aware authorization: identity policies + permission boundary + resource policy
# ------------------------------------------------------------------------------------------------
RESOURCE_STMT_KEYS = {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}


@dataclass
class Principal:
    """Who is asking. For a role session, policies/boundary/arn are the role's and context carries token_issue_time."""
    arn: str
    policies: list[Policy]
    boundary: Policy | None = None
    context: dict = field(default_factory=dict)


def principal_for(identity: Identity, context: dict | None = None) -> Principal:
    return Principal(identity.arn, identity.policies, identity.permissions_boundary, dict(context or {}))


def _principal_matches(stmt_principal, principal_arn: str, account_id: str, effect: str) -> str:
    """'match' | 'skip' | 'unknown' for a resource-policy Principal element (same-account model)."""
    if stmt_principal == "*":
        return "match"
    if not isinstance(stmt_principal, dict):
        return "unknown"
    aws = as_list(stmt_principal.get("AWS"))
    if not aws:
        return "skip"  # Service / Federated principals never apply to IAM users or role sessions
    if "*" in aws or principal_arn in aws:
        return "match"
    root = f"arn:aws:iam::{account_id}:root"
    if root in aws or account_id in aws:
        # Allow to the account root delegates to IAM policies (no direct grant); a Deny applies to everyone.
        return "match" if effect == "Deny" else "skip"
    if any(":assumed-role/" in a for a in aws):
        return "unknown"
    return "skip"


def evaluate_resource_policy(doc: dict | None, label: str, principal: Principal, account_id: str, action: str,
                             resource: str) -> Decision:
    d = Decision(IMPLICIT_DENY)
    for idx, stmt in enumerate(as_list((doc or {}).get("Statement"))):
        ref = f"{label}#{stmt.get('Sid') or idx}"
        if set(stmt) - RESOURCE_STMT_KEYS:  # NotPrincipal, NotAction, NotResource ...
            if _action_match(as_list(stmt.get("Action")) or ["*"], action) or "NotAction" in stmt:
                d.unknown_refs.append(ref)
            continue
        if not _action_match(as_list(stmt.get("Action")), action) or not _resource_match(as_list(stmt.get("Resource")), resource):
            continue
        who = _principal_matches(stmt.get("Principal"), principal.arn, account_id, stmt.get("Effect", "Allow"))
        if who == "skip":
            continue
        cond = _condition_state(stmt.get("Condition") or {}, principal.context)
        if cond == "false":
            continue
        if who == "unknown" or cond == "unknown":
            d.unknown_refs.append(ref)
            continue
        (d.deny_refs if stmt.get("Effect") == "Deny" else d.allow_refs).append(ref)
    d.result = DENY if d.deny_refs else UNKNOWN if d.unknown_refs else ALLOW if d.allow_refs else IMPLICIT_DENY
    return d


def authorize(principal: Principal, action: str, resource: str, resource_policy: dict | None = None,
              resource_label: str = "resource-policy", account_id: str = "") -> Decision:
    """Same-account decision: explicit Deny anywhere wins; allowed if (identity Allow within boundary) OR resource-policy Allow.

    Simplification (documented): a resource-policy grant naming the principal ARN is not limited by the boundary.
    """
    ident = evaluate(principal.policies, action, resource, principal.context)
    bnd = evaluate([principal.boundary], action, resource, principal.context) if principal.boundary else None
    res = evaluate_resource_policy(resource_policy, resource_label, principal, account_id, action, resource) \
        if resource_policy else Decision(IMPLICIT_DENY)
    parts = [x for x in (ident, bnd, res) if x is not None]
    out = Decision(IMPLICIT_DENY, deny_refs=[r for x in parts for r in x.deny_refs],
                   unknown_refs=[r for x in parts for r in x.unknown_refs])
    if out.deny_refs:
        out.result = DENY
        return out
    identity_ok = ident.result == ALLOW and (bnd is None or bnd.result == ALLOW)
    identity_unknown = ident.result in (ALLOW, UNKNOWN) and (bnd is None or bnd.result in (ALLOW, UNKNOWN)) and not identity_ok
    if identity_ok or res.result == ALLOW:
        out.result = ALLOW
        out.allow_refs = (ident.allow_refs + (bnd.allow_refs if bnd else []) if identity_ok else []) + res.allow_refs
    elif identity_unknown or res.result == UNKNOWN:
        out.result = UNKNOWN
    return out


def authorize_any(principal: Principal, action: str, resources: list[str], resource_policy: dict | None = None,
                  resource_label: str = "resource-policy", account_id: str = "") -> tuple[str, list[str], list[str]]:
    """ALLOW if any resource is allowed; else UNKNOWN if any unknown. Returns (result, statement refs, allowed resources)."""
    allowed, refs, unknown = [], [], False
    for r in resources:
        d = authorize(principal, action, r, resource_policy, resource_label, account_id)
        if d.allowed:
            allowed.append(r)
            refs.extend(d.allow_refs)
        elif d.result == UNKNOWN:
            unknown = True
            refs.extend(d.unknown_refs)
    if allowed:
        return ALLOW, sorted(set(refs)), allowed
    return (UNKNOWN if unknown else IMPLICIT_DENY), sorted(set(refs)), []


def authorize_all(principal: Principal, action: str, resources: list[str], resource_policy: dict | None = None,
                  account_id: str = "") -> str:
    results = {authorize(principal, action, r, resource_policy, account_id=account_id).result for r in resources}
    if results == {ALLOW}:
        return ALLOW
    if DENY in results or IMPLICIT_DENY in results:
        return DENY
    return UNKNOWN
