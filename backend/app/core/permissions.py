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
    """Return 'true', 'false' or 'unknown' for a statement Condition block."""
    if not condition:
        return "true"
    if set(condition) != {"DateLessThan"} or set(condition["DateLessThan"]) != {"aws:TokenIssueTime"}:
        return "unknown"
    limit = datetime.fromisoformat(str(condition["DateLessThan"]["aws:TokenIssueTime"]).replace("Z", "+00:00"))
    issued = context.get("token_issue_time")
    if issued is None:  # long-term credentials or a session issued in the future (new assumption)
        return "false"
    return "true" if issued < limit else "false"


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
    for p in identity.policies:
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
