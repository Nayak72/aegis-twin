"""Restricted IAM policy evaluator for the lab policy patterns.

Supported: Effect / Action / Resource with '*' and '?' wildcards; explicit Deny
overriding Allow; identity policies, permission boundaries, session policies,
SCP guardrails and S3/Lambda resource policies (same account); same-account trust
policies; String/Arn/Bool/Null/Date condition operators on resolvable context keys.

Anything else (NotAction, NotResource, NotPrincipal, attacker-controlled condition
keys such as aws:SourceIp, set operators, ...) is reported as UNKNOWN - never
assumed safe.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime
from fnmatch import fnmatchcase
from typing import Any, Iterable

from ..schemas import Identity, OrganizationalLevel, Policy

ALLOW, DENY, IMPLICIT_DENY, UNKNOWN = "ALLOW", "DENY", "IMPLICIT_DENY", "UNKNOWN"
SUPPORTED_KEYS = {"Sid", "Effect", "Action", "Resource", "Condition"}
RCP_SUPPORTED_SERVICES = frozenset({"s3", "sts", "kms", "sqs", "secretsmanager"})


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


NEGATED = {"StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike", "ArnNotEquals", "ArnNotLike"}
# Keys whose value an attacker controls or that AegisTwin cannot know for a hypothetical request -> UNKNOWN.
UNRESOLVABLE_PREFIXES = ("aws:SourceIp", "aws:SourceVpc", "aws:SourceVpce", "aws:MultiFactorAuth", "aws:CurrentTime",
                         "aws:EpochTime", "aws:UserAgent", "aws:Referer", "aws:RequestTag/", "aws:TagKeys", "aws:CalledVia",
                         "aws:ViaAWSService", "aws:SourceArn", "aws:SourceAccount", "aws:PrincipalOrg", "s3:", "dynamodb:", "lambda:",
                         "sts:", "iam:")


class _Unresolvable(Exception):
    pass


def _context_value(key: str, context: dict):
    """Resolve a condition key from the evaluation context. Returns (present, value) or raises _Unresolvable."""
    k = key.lower()
    simple = {"aws:tokenissuetime": "token_issue_time", "aws:principalarn": "principal_arn", "aws:principalaccount": "account_id",
              "aws:resourceaccount": "resource_account_id", "aws:requestedregion": "region", "aws:principaltype": "principal_type",
              "aws:username": "username", "aws:userid": "userid", "aws:principalorgid": "principal_org_id",
              "aws:resourceorgid": "resource_org_id"}
    if k == "aws:securetransport":
        return True, context.get("secure_transport", True)
    if k == "aws:tokenissuetime":
        # Absent for long-term access keys and for sessions that would be issued in the future (new assumptions).
        v = context.get("token_issue_time")
        return v is not None, v
    if k == "aws:resourceaccount" and "resource_account_id" not in context and "account_id" in context:
        v = context["account_id"]
        return v is not None, v
    if k in simple:
        if simple[k] not in context:
            raise _Unresolvable(key)
        v = context[simple[k]]
        return v is not None, v
    if k.startswith("aws:principaltag/"):
        tags = context.get("principal_tags")
        if tags is None:
            raise _Unresolvable(key)
        name = key.split("/", 1)[1]
        return name in tags, tags.get(name)
    if k.startswith("aws:resourcetag/"):
        tags = context.get("resource_tags")
        if tags is None:
            raise _Unresolvable(key)
        name = key.split("/", 1)[1]
        return name in tags, tags.get(name)
    raise _Unresolvable(key)


def _compare(op: str, actual, wanted: list) -> bool:
    base = op.replace("IfExists", "")
    if base in ("StringEquals", "ArnEquals", "StringNotEquals", "ArnNotEquals"):
        hit = str(actual) in [str(w) for w in wanted]
    elif base in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"):
        hit = str(actual).lower() in [str(w).lower() for w in wanted]
    elif base in ("StringLike", "ArnLike", "StringNotLike", "ArnNotLike"):
        hit = any(fnmatchcase(str(actual), str(w)) for w in wanted)
    elif base == "Bool":
        hit = str(actual).lower() in [str(w).lower() for w in wanted]
    elif base.startswith("Date"):
        a = actual if isinstance(actual, datetime) else datetime.fromisoformat(str(actual).replace("Z", "+00:00"))
        ws = [datetime.fromisoformat(str(w).replace("Z", "+00:00")) for w in wanted]
        hit = {"DateEquals": any(a == w for w in ws), "DateNotEquals": all(a != w for w in ws),
               "DateLessThan": any(a < w for w in ws), "DateLessThanEquals": any(a <= w for w in ws),
               "DateGreaterThan": any(a > w for w in ws), "DateGreaterThanEquals": any(a >= w for w in ws)}[base]
        return hit
    else:
        raise _Unresolvable(op)
    return (not hit) if base in NEGATED else hit


SUPPORTED_OPERATORS = {"StringEquals", "StringNotEquals", "StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase", "StringLike",
                       "StringNotLike", "ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike", "Bool", "Null", "DateEquals",
                       "DateNotEquals", "DateLessThan", "DateLessThanEquals", "DateGreaterThan", "DateGreaterThanEquals"}


def _condition_state(condition: dict, context: dict) -> str:
    """Return 'true', 'false' or 'unknown' for a statement Condition block (operators and keys AND-ed).

    Supported operators: String*, Arn*, Bool, Null, Date* (with ...IfExists). Supported keys: aws:TokenIssueTime,
    aws:SecureTransport (requests are TLS), aws:PrincipalArn/Account/Type, aws:username, aws:userid, aws:ResourceAccount,
    aws:RequestedRegion, aws:PrincipalTag/*, aws:ResourceTag/*. Attacker-controlled or request-specific keys (source IP,
    MFA, request tags, service-specific keys, ...) and set operators (ForAnyValue/ForAllValues) are UNKNOWN.
    Missing keys follow AWS semantics: positive operators are false, negated operators true, ...IfExists true.
    """
    if not condition:
        return "true"
    try:
        for operator, block in condition.items():
            if not isinstance(block, dict) or ":" in operator:  # ForAnyValue:/ForAllValues:
                return "unknown"
            base = operator.replace("IfExists", "")
            if base not in SUPPORTED_OPERATORS:
                return "unknown"
            for key, value in block.items():
                if key.startswith(UNRESOLVABLE_PREFIXES) and not key.lower().startswith("aws:principaltag/"):
                    return "unknown"
                present, actual = _context_value(key, context)
                try:
                    wanted = [_resolve(str(v), context, wildcard_safe=base in ("StringLike", "StringNotLike", "ArnLike", "ArnNotLike"))
                              if isinstance(v, str) else v for v in as_list(value)]
                except _MissingVariable:
                    wanted = []  # a missing policy variable never equals anything
                if base == "Null":
                    ok = (not present) == (str(wanted[0]).lower() == "true")
                elif not present:
                    ok = operator.endswith("IfExists") or base in NEGATED or base == "DateNotEquals"
                else:
                    ok = _compare(operator, actual, wanted)
                if not ok:
                    return "false"
    except (_Unresolvable, ValueError, IndexError):
        return "unknown"
    return "true"


_POLICY_VAR = re.compile(r"\$\{([^}]+)\}")
_SPECIAL_VARS = {"*": "[*]", "?": "[?]", "$": "$"}  # ${*} and ${?} are literal characters, not wildcards


class _MissingVariable(Exception):
    """A policy variable whose key is absent: AWS treats the element as not matching."""


def _resolve(text: str, context: dict, wildcard_safe: bool) -> str:
    """Substitute IAM policy variables (${aws:username}, ${aws:PrincipalTag/team}, ...). Raises _MissingVariable when a
    key is absent and _Unresolvable for keys AegisTwin cannot know (attacker-controlled / request-specific)."""
    if "${" not in text:
        return text

    def sub(m):
        name = m.group(1)
        if name in _SPECIAL_VARS:
            return _SPECIAL_VARS[name] if wildcard_safe else name
        if name.startswith(UNRESOLVABLE_PREFIXES) and not name.lower().startswith("aws:principaltag/"):
            raise _Unresolvable(name)
        present, value = _context_value(name, context)
        if not present:
            raise _MissingVariable(name)
        value = str(value)
        return value.replace("*", "[*]").replace("?", "[?]") if wildcard_safe else value

    return _POLICY_VAR.sub(sub, text)


def _resource_state(patterns: list, resource: str, context: dict) -> str:
    """'match' | 'nomatch' | 'unknown' for a statement's Resource list with policy variables resolved."""
    resolved, unknown = [], False
    for p in patterns:
        try:
            resolved.append(_resolve(str(p), context, wildcard_safe=True))
        except _MissingVariable:
            continue
        except _Unresolvable:
            unknown = True
    if _resource_match(resolved, resource):
        return "match"
    return "unknown" if unknown else "nomatch"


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
            rstate = _resource_state(as_list(stmt.get("Resource")), resource, context)
            if rstate == "nomatch":
                continue
            if rstate == "unknown":
                d.unknown_refs.append(ref)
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


def trust_allows(role: Identity, caller_arn: str, account_id: str, context: dict | None = None) -> str:
    """Does the role trust policy allow this same-account IAM principal to assume it? Conditions use the caller's context."""
    if not role.trust_policy:
        return IMPLICIT_DENY
    allowed, unknown = False, False
    for stmt in as_list(role.trust_policy.get("Statement")):
        if not _action_match(as_list(stmt.get("Action")), "sts:AssumeRole"):
            continue
        principal = stmt.get("Principal")
        if set(stmt) - {"Sid", "Effect", "Action", "Principal", "Condition"}:
            unknown = True
            continue
        cond = _condition_state(stmt.get("Condition") or {}, dict(context or {}, account_id=account_id))
        if cond == "false":
            continue
        if cond == "unknown":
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
                warnings.append(f"{identity.id}: cross-account trust principal {a} is modelled as an external entry point")
    return warnings


# ------------------------------------------------------------------------------------------------
# Principal-aware authorization: identity policies + permission boundary + resource policy
# ------------------------------------------------------------------------------------------------
RESOURCE_STMT_KEYS = {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"}


@dataclass
class Principal:
    """Who is asking.

    kind: "user" | "role" | "session" | "external".
    scp_levels: principal-account organizational hierarchy (Root -> OU -> Account) for hierarchical SCP evaluation.
    scps: legacy/flat account-level SCP list (wrapped cleanly if scp_levels is omitted).
    resource_org_levels: default resource-owner account hierarchy for RCP evaluation (never treated as principal SCPs).
    """
    arn: str
    policies: list[Policy]
    boundary: Policy | None = None
    context: dict = field(default_factory=dict)
    kind: str = "user"
    session_arn: str | None = None
    session_policy: Policy | None = None
    scps: list[Policy] = field(default_factory=list)
    scp_levels: list[OrganizationalLevel] = field(default_factory=list)
    resource_org_levels: list[OrganizationalLevel] = field(default_factory=list)
    service_linked_role: bool = False
    is_management_account: bool | None = None
    resource_owner_is_management_account: bool | None = None
    scp_enabled: bool | None = None
    rcp_enabled: bool | None = None
    guardrail_visibility: str = "complete"


def principal_for(identity: Identity, context: dict | None = None, env=None, session=None) -> Principal:
    """Build the evaluation principal (and its condition context) for an identity or one of its role sessions."""
    account = identity.arn.split(":")[4] if identity.arn.count(":") >= 5 else ""
    ctx = {"principal_arn": identity.arn, "account_id": account, "principal_tags": dict(identity.tags),
           "principal_type": "User" if identity.type == "IAM_USER" else "AssumedRole", "secure_transport": True}
    if identity.type == "IAM_USER":
        ctx["username"] = identity.name
    if env is not None:
        ctx["region"] = env.region
        if getattr(env, "org_id", None):
            ctx["principal_org_id"] = env.org_id
            ctx["resource_org_id"] = env.org_id
    ctx.update(context or {})
    kind = "user" if identity.type == "IAM_USER" else ("session" if session is not None or "token_issue_time" in ctx else "role")
    session_arn = None
    session_policy = None
    if session is not None:
        session_arn = f"arn:aws:sts::{account}:assumed-role/{identity.name}/{session.session_name or session.id}"
        session_policy = Policy(name=f"session-policy:{session.id}", document=session.session_policy) if session.session_policy else None
    is_slr = bool(getattr(identity, "service_linked_role", False)) or ":role/aws-service-role/" in identity.arn
    org_levels = list(getattr(env, "org_levels", []) or []) if env is not None else []
    res_org_levels = list(getattr(env, "resource_org_levels", []) or org_levels) if env is not None else []
    return Principal(
        identity.arn,
        identity.policies,
        identity.permissions_boundary,
        ctx,
        kind,
        session_arn,
        session_policy,
        list(getattr(env, "scps", []) or []) if env is not None else [],
        scp_levels=org_levels,
        resource_org_levels=res_org_levels,
        service_linked_role=is_slr,
        is_management_account=getattr(env, "is_management_account", None) if env is not None else None,
        resource_owner_is_management_account=getattr(env, "is_management_account", None) if env is not None else None,
        scp_enabled=getattr(env, "scp_enabled", None) if env is not None else None,
        rcp_enabled=getattr(env, "rcp_enabled", None) if env is not None else None,
        guardrail_visibility=getattr(env, "guardrail_visibility", "complete") if env is not None else "complete",
    )


def _principal_matches(stmt_principal, principal: Principal, account_id: str, effect: str) -> str:
    """'match' | 'session' | 'skip' | 'unknown' for a resource-policy Principal element (same-account model).

    'session' means the grant names the assumed-role SESSION ARN (not limited by boundary/session policy).
    """
    if stmt_principal == "*":
        return "match"
    if not isinstance(stmt_principal, dict):
        return "unknown"
    aws = as_list(stmt_principal.get("AWS"))
    if not aws:
        return "skip"  # Service / Federated principals never apply to IAM users or role sessions
    if principal.session_arn and principal.session_arn in aws:
        return "session"
    if "*" in aws or principal.arn in aws:
        return "match"
    if principal.kind == "external" and principal.arn.count(":") >= 5:
        ext_account = principal.arn.split(":")[4]
        if ext_account in aws or f"arn:aws:iam::{ext_account}:root" in aws:
            return "match"
    root = f"arn:aws:iam::{account_id}:root"
    if root in aws or account_id in aws:
        # Allow to the account root delegates to IAM policies (no direct grant); a Deny applies to everyone.
        return "match" if effect == "Deny" else "skip"
    if principal.kind == "session" and not principal.session_arn and any(":assumed-role/" in a for a in aws):
        return "unknown"  # session name unknown: cannot tell whether a session-ARN grant matches
    return "skip"


def evaluate_resource_policy(doc: dict | None, label: str, principal: Principal, account_id: str, action: str,
                             resource: str, context: dict | None = None) -> Decision:
    """Evaluate a resource policy. Allow refs that name the session ARN are tagged with a 'session::' prefix."""
    d = Decision(IMPLICIT_DENY)
    context = context if context is not None else principal.context
    for idx, stmt in enumerate(as_list((doc or {}).get("Statement"))):
        ref = f"{label}#{stmt.get('Sid') or idx}"
        if set(stmt) - RESOURCE_STMT_KEYS:  # NotPrincipal, NotAction, NotResource ...
            if _action_match(as_list(stmt.get("Action")) or ["*"], action) or "NotAction" in stmt:
                d.unknown_refs.append(ref)
            continue
        if not _action_match(as_list(stmt.get("Action")), action):
            continue
        rstate = _resource_state(as_list(stmt.get("Resource")), resource, context)
        if rstate == "nomatch":
            continue
        if rstate == "unknown":
            d.unknown_refs.append(ref)
            continue
        who = _principal_matches(stmt.get("Principal"), principal, account_id, stmt.get("Effect", "Allow"))
        if who == "skip":
            continue
        cond = _condition_state(stmt.get("Condition") or {}, context)
        if cond == "false":
            continue
        if who == "unknown" or cond == "unknown":
            d.unknown_refs.append(ref)
            continue
        if stmt.get("Effect") == "Deny":
            d.deny_refs.append(ref)
        else:
            d.allow_refs.append(("session::" if who == "session" else "") + ref)
    d.result = DENY if d.deny_refs else UNKNOWN if d.unknown_refs else ALLOW if d.allow_refs else IMPLICIT_DENY
    return d


def _evaluate_hierarchical_scp(principal: Principal, action: str, resource: str, ctx: dict) -> Decision | None:
    """Evaluate SCPs strictly against the principal's account hierarchy (Root -> OU -> Account).

    - Management account and AWS service-linked roles are exempt from SCP restrictions.
    - External cross-account principals do not use this account's SCPs.
    - Within each level: union of Allows (explicit Deny -> DENY).
    - Across levels: EVERY level must Allow; any unreadable level or incomplete ancestry -> UNKNOWN.
    """
    if principal.service_linked_role or principal.is_management_account is True or principal.kind == "external":
        return None
    if principal.scp_enabled is False:
        return None

    levels = list(principal.scp_levels)
    if not levels and principal.scps:
        levels = [OrganizationalLevel(level_type="account", target_id="account", policies=principal.scps)]
    if not levels:
        return None

    deny_refs: list[str] = []
    unknown_refs: list[str] = []
    allow_refs: list[str] = []
    any_implicit_deny = False

    for lvl in levels:
        if not lvl.scp_readable or not lvl.ancestry_complete:
            unknown_refs.append(f"scp:{lvl.level_type}:{lvl.target_id}:incomplete")
            continue
        if not lvl.policies:
            # No SCP policies attached at an inspected level -> fails to grant an SCP allow
            any_implicit_deny = True
            continue
        dec = evaluate(lvl.policies, action, resource, ctx)
        if dec.deny_refs:
            deny_refs.extend(dec.deny_refs)
        elif dec.result == UNKNOWN:
            unknown_refs.extend(dec.unknown_refs)
        elif dec.result == ALLOW:
            allow_refs.extend(dec.allow_refs)
        else:
            any_implicit_deny = True

    if deny_refs:
        return Decision(DENY, deny_refs=deny_refs, unknown_refs=unknown_refs)
    if any_implicit_deny:
        return Decision(IMPLICIT_DENY, unknown_refs=unknown_refs)
    if unknown_refs:
        return Decision(UNKNOWN, unknown_refs=unknown_refs)
    return Decision(ALLOW, allow_refs=allow_refs)


def _evaluate_rcp_statement(doc: dict | None, label: str, principal: Principal, account_id: str, action: str, resource: str, ctx: dict) -> Decision:
    """Evaluate a single Resource Control Policy statement list (requires Principal: '*' or {'AWS': '*'})."""
    d = Decision(IMPLICIT_DENY)
    for idx, stmt in enumerate(as_list((doc or {}).get("Statement"))):
        ref = f"{label}#{stmt.get('Sid') or idx}"
        if set(stmt) - RESOURCE_STMT_KEYS:
            if _action_match(as_list(stmt.get("Action")) or ["*"], action) or "NotAction" in stmt:
                d.unknown_refs.append(ref)
            continue
        sp = stmt.get("Principal")
        principal_all = sp == "*" or (isinstance(sp, dict) and "*" in as_list(sp.get("AWS")))
        if not principal_all:
            # AWS RCPs only permit "*" in Principal; unknown shapes stay UNKNOWN
            d.unknown_refs.append(ref)
            continue
        if not _action_match(as_list(stmt.get("Action")), action):
            continue
        rstate = _resource_state(as_list(stmt.get("Resource")), resource, ctx)
        if rstate == "nomatch":
            continue
        if rstate == "unknown":
            d.unknown_refs.append(ref)
            continue
        cond = _condition_state(stmt.get("Condition") or {}, ctx)
        if cond == "false":
            continue
        if cond == "unknown":
            d.unknown_refs.append(ref)
            continue
        if stmt.get("Effect") == "Deny":
            d.deny_refs.append(ref)
        else:
            d.allow_refs.append(ref)
    d.result = DENY if d.deny_refs else UNKNOWN if d.unknown_refs else ALLOW if d.allow_refs else IMPLICIT_DENY
    return d


def _evaluate_hierarchical_rcp(
    principal: Principal,
    action: str,
    resource: str,
    ctx: dict,
    *,
    resource_org_levels: list[OrganizationalLevel] | None = None,
    resource_owner_is_management_account: bool | None = None,
    rcp_enabled: bool | None = None,
    account_id: str = "",
) -> Decision | None:
    """Evaluate RCPs strictly against the resource-owner account hierarchy (never principal-attached!).

    Applies strictly to RCP-supported services (S3, STS, KMS, SQS, Secrets Manager). Management account
    resources are exempt; within each level union of Allows, across levels every level must Allow.
    """
    service = action.split(":", 1)[0].lower() if ":" in action else ""
    if service not in RCP_SUPPORTED_SERVICES:
        return None
    eff_mgmt = principal.resource_owner_is_management_account if resource_owner_is_management_account is None else resource_owner_is_management_account
    if eff_mgmt is True:
        return None
    eff_rcp_enabled = principal.rcp_enabled if rcp_enabled is None else rcp_enabled
    if eff_rcp_enabled is False:
        return None
    levels = list(resource_org_levels if resource_org_levels is not None else principal.resource_org_levels)
    if not levels:
        # Unknown resource org levels while RCPs are explicitly enabled -> uncertain
        if eff_rcp_enabled is True:
            return Decision(UNKNOWN, unknown_refs=["rcp:hierarchy:unavailable"])
        return None
    # Only enforce if at least one level carries RCP policies, has unreadable/incomplete RCP state, or rcp_enabled is True
    has_any_rcp = eff_rcp_enabled is True or any(lvl.rcp_policies or not lvl.rcp_readable or not lvl.ancestry_complete for lvl in levels)
    if not has_any_rcp:
        return None

    deny_refs: list[str] = []
    unknown_refs: list[str] = []
    allow_refs: list[str] = []
    any_implicit_deny = False

    for lvl in levels:
        if not lvl.rcp_readable or not lvl.ancestry_complete:
            unknown_refs.append(f"rcp:{lvl.level_type}:{lvl.target_id}:incomplete")
            continue
        if not lvl.rcp_policies:
            any_implicit_deny = True
            continue
        level_decs = [_evaluate_rcp_statement(p.document, p.name, principal, account_id, action, resource, ctx) for p in lvl.rcp_policies]
        lvl_denies = [r for d in level_decs for r in d.deny_refs]
        lvl_unk = [r for d in level_decs for r in d.unknown_refs]
        lvl_allows = [r for d in level_decs for r in d.allow_refs]
        if lvl_denies:
            deny_refs.extend(lvl_denies)
        if lvl_unk:
            unknown_refs.extend(lvl_unk)
        if lvl_allows and not lvl_denies and not lvl_unk:
            allow_refs.extend(lvl_allows)
        elif not lvl_denies and not lvl_unk and not lvl_allows:
            any_implicit_deny = True

    if deny_refs:
        return Decision(DENY, deny_refs=deny_refs, unknown_refs=unknown_refs)
    if any_implicit_deny:
        return Decision(IMPLICIT_DENY, unknown_refs=unknown_refs)
    if unknown_refs:
        return Decision(UNKNOWN, unknown_refs=unknown_refs)
    return Decision(ALLOW, allow_refs=allow_refs)


def authorize(
    principal: Principal,
    action: str,
    resource: str,
    resource_policy: dict | None = None,
    resource_label: str = "resource-policy",
    account_id: str = "",
    resource_tags: dict | None = None,
    *,
    resource_owner_account_id: str | None = None,
    resource_org_levels: list[OrganizationalLevel] | None = None,
    resource_owner_is_management_account: bool | None = None,
    rcp_enabled: bool | None = None,
) -> Decision:
    """AWS authorization evaluation combining identity, boundary, session, resource, principal-SCP, and resource-RCP layers."""
    ctx = dict(principal.context)
    ctx.setdefault("account_id", account_id)
    if resource_owner_account_id:
        ctx["resource_account_id"] = resource_owner_account_id
    elif account_id and "resource_account_id" not in ctx:
        ctx["resource_account_id"] = account_id
    if resource_tags is not None:
        ctx["resource_tags"] = resource_tags
    ident = evaluate(principal.policies, action, resource, ctx)
    bnd = evaluate([principal.boundary], action, resource, ctx) if principal.boundary else None
    sess = evaluate([principal.session_policy], action, resource, ctx) if principal.session_policy else None
    scp = _evaluate_hierarchical_scp(principal, action, resource, ctx)
    rcp = _evaluate_hierarchical_rcp(
        principal, action, resource, ctx,
        resource_org_levels=resource_org_levels,
        resource_owner_is_management_account=resource_owner_is_management_account,
        rcp_enabled=rcp_enabled,
        account_id=resource_owner_account_id or account_id,
    )
    res = evaluate_resource_policy(resource_policy, resource_label, principal, account_id, action, resource, ctx) \
        if resource_policy else Decision(IMPLICIT_DENY)
    parts = [x for x in (ident, bnd, sess, scp, rcp, res) if x is not None]
    out = Decision(IMPLICIT_DENY, deny_refs=[r for x in parts for r in x.deny_refs],
                   unknown_refs=[r for x in parts for r in x.unknown_refs])
    if out.deny_refs:
        out.result = DENY
        return out
    if scp is not None and scp.result != ALLOW:
        out.result = UNKNOWN if scp.result == UNKNOWN else IMPLICIT_DENY
        return out
    if rcp is not None and rcp.result != ALLOW:
        out.result = UNKNOWN if rcp.result == UNKNOWN else IMPLICIT_DENY
        return out

    def within(*limits) -> str:
        states = [x.result for x in limits if x is not None]
        if all(s == ALLOW for s in states):
            return ALLOW
        return UNKNOWN if all(s in (ALLOW, UNKNOWN) for s in states) else IMPLICIT_DENY

    identity_state = within(ident, bnd, sess)
    direct_grant = any(not r.startswith("session::") for r in res.allow_refs)
    session_grant = any(r.startswith("session::") for r in res.allow_refs)
    if res.result == ALLOW and (session_grant or principal.kind != "session"):
        resource_state = ALLOW  # user ARN / session ARN grants are not limited by boundary or session policy
    elif res.result == ALLOW and direct_grant:
        resource_state = within(res, bnd, sess)  # role-ARN grant used by a session: limited like identity policies
    else:
        resource_state = res.result if res.result == UNKNOWN else IMPLICIT_DENY
    if ALLOW in (identity_state, resource_state):
        out.result = ALLOW
        out.allow_refs = (ident.allow_refs if identity_state == ALLOW else []) + \
            ([r.replace("session::", "") for r in res.allow_refs] if resource_state == ALLOW else [])
    elif UNKNOWN in (identity_state, resource_state):
        out.result = UNKNOWN
    return out


def authorize_any(principal: Principal, action: str, resources: list[str], resource_policy: dict | None = None,
                  resource_label: str = "resource-policy", account_id: str = "",
                  resource_tags: dict | None = None) -> tuple[str, list[str], list[str]]:
    """ALLOW if any resource is allowed; else UNKNOWN if any unknown. Returns (result, statement refs, allowed resources)."""
    allowed, refs, unknown = [], [], False
    for r in resources:
        d = authorize(principal, action, r, resource_policy, resource_label, account_id, resource_tags)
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
                  account_id: str = "", resource_tags: dict | None = None) -> str:
    results = {authorize(principal, action, r, resource_policy, account_id=account_id, resource_tags=resource_tags).result
               for r in resources}
    if results == {ALLOW}:
        return ALLOW
    if DENY in results or IMPLICIT_DENY in results:
        return DENY
    return UNKNOWN
