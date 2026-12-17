"""Native Google Cloud Platform IAM permission evaluator (tri-state: ALLOW | DENY | UNKNOWN).

Implements separate evaluation stages for:
1. Service account state & discovery completeness.
2. IAM Allow policies (project, hierarchy ancestors, and resource/SA-specific bindings + role expansion).
3. Safe AST/recursive-descent CEL condition subset (never Python eval(); unknown syntax yields UNKNOWN).
4. IAM Deny v2 policies (principals, exceptions, permissions, and denial conditions).
5. Principal Access Boundary (PAB) policies by applicable principal set.
6. Organization configuration constraint applicability (NOT_APPLICABLE when confirmed standalone_no_org).
7. Service-specific authorization semantics (Cloud Storage UBLA/PAP, Firestore server IAM, Cloud Run invoker vs runtime SA, SA impersonation).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ..schemas import (
    DenyPolicy,
    Environment,
    IamBinding,
    IamCondition,
    IamPolicy,
    Identity,
    PrincipalAccessBoundaryPolicy,
    Resource,
    RoleDefinition,
)
from .lab_model import as_utc, builtin_role_definitions, utcnow

ALLOW = "ALLOW"
DENY = "DENY"
UNKNOWN = "UNKNOWN"

# GCP IAM Deny v2 supports a documented subset of permissions (and wildcards on supported groups);
# permissions outside common deny support are evaluated conservatively.
DENY_SUPPORTED_PREFIXES = (
    "storage.objects.",
    "datastore.entities.",
    "run.routes.",
    "iam.serviceAccounts.",
)

_TOKEN_RE = re.compile(
    r'\s*(?:(\|\||&&|<=|>=|==|!=|[!().,<>=])|"([^"\\]*(?:\\.[^"\\]*)*)"|([A-Za-z_][A-Za-z0-9_]*))'
)


@dataclass
class Decision:
    decision: str = DENY  # Strictly one of ALLOW | DENY | UNKNOWN
    reason_code: str = "implicit_deny_no_binding"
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
        }


# --------------------------------------------------------------------------- Safe CEL subset parser (no eval())

class _CelParseError(ValueError):
    pass


def _tokenize_cel(expr: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    pos = 0
    while pos < len(expr):
        if expr[pos].isspace():
            pos += 1
            continue
        m = _TOKEN_RE.match(expr, pos)
        if not m:
            raise _CelParseError(f"unsupported CEL syntax near {expr[pos:pos+16]!r}")
        op, string_lit, ident = m.groups()
        if op is not None:
            tokens.append(("OP", op))
        elif string_lit is not None:
            tokens.append(("STR", string_lit.replace('\\"', '"')))
        else:
            tokens.append(("ID", ident))
        pos = m.end()
    return tokens


def _parse_iso_ts(val: str) -> datetime:
    dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


class _CelEvaluator:
    """Recursive-descent evaluator for the supported AegisTwin GCP CEL condition subset."""

    def __init__(self, tokens: list[tuple[str, str]], res_ctx: dict[str, Any], now: datetime):
        self.tokens = tokens
        self.pos = 0
        self.ctx = res_ctx
        self.now = now

    def peek(self) -> tuple[str, str] | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def consume(self, expected_val: str | None = None) -> tuple[str, str]:
        tok = self.peek()
        if tok is None:
            raise _CelParseError("unexpected end of CEL expression")
        if expected_val is not None and tok[1] != expected_val:
            raise _CelParseError(f"expected {expected_val!r}, got {tok[1]!r}")
        self.pos += 1
        return tok

    def eval_expr(self) -> bool:
        val = self.eval_or()
        if self.peek() is not None:
            raise _CelParseError(f"unexpected trailing token {self.peek()[1]!r}")
        return val

    def eval_or(self) -> bool:
        left = self.eval_and()
        while self.peek() == ("OP", "||"):
            self.consume("||")
            right = self.eval_and()
            left = left or right
        return left

    def eval_and(self) -> bool:
        left = self.eval_unary()
        while self.peek() == ("OP", "&&"):
            self.consume("&&")
            right = self.eval_unary()
            left = left and right
        return left

    def eval_unary(self) -> bool:
        if self.peek() == ("OP", "!"):
            self.consume("!")
            return not self.eval_unary()
        return self.eval_primary()

    def eval_primary(self) -> bool:
        if self.peek() == ("OP", "("):
            self.consume("(")
            val = self.eval_or()
            self.consume(")")
            return val
        lhs = self.eval_atom()
        tok = self.peek()
        if tok and tok[0] == "OP" and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
            op = self.consume()[1]
            rhs = self.eval_atom()
            return self._compare(lhs, op, rhs)
        if isinstance(lhs, bool):
            return lhs
        raise _CelParseError("expected boolean CEL expression")

    def _compare(self, lhs: Any, op: str, rhs: Any) -> bool:
        if type(lhs) is not type(rhs):
            raise _CelParseError(f"incompatible CEL comparison types: {type(lhs).__name__} vs {type(rhs).__name__}")
        if op == "==":
            return lhs == rhs
        if op == "!=":
            return lhs != rhs
        if op == "<":
            return lhs < rhs
        if op == "<=":
            return lhs <= rhs
        if op == ">":
            return lhs > rhs
        return lhs >= rhs

    def eval_atom(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise _CelParseError("empty CEL atom")
        if tok[0] == "STR":
            return self.consume()[1]
        if tok[0] == "ID":
            parts = [self.consume()[1]]
            while self.peek() == ("OP", "."):
                self.consume(".")
                nxt = self.consume()
                if nxt[0] != "ID":
                    raise _CelParseError("expected identifier after '.'")
                parts.append(nxt[1])
            if self.peek() == ("OP", "("):
                args = self._call_args()
                return self._call_fn(".".join(parts), args)
            dotted = ".".join(parts)
            if dotted == "true":
                return True
            if dotted == "false":
                return False
            if dotted == "resource.name":
                return str(self.ctx.get("resource_name") or "")
            if dotted == "resource.type":
                return str(self.ctx.get("resource_type") or "")
            if dotted == "resource.service":
                return str(self.ctx.get("resource_service") or "")
            if dotted == "request.time":
                return self.now
            raise _CelParseError(f"unsupported CEL attribute {dotted!r}")
        raise _CelParseError(f"unexpected CEL token {tok!r}")

    def _call_args(self) -> list[Any]:
        self.consume("(")
        args: list[Any] = []
        if self.peek() != ("OP", ")"):
            while True:
                args.append(self.eval_atom())
                if self.peek() == ("OP", ","):
                    self.consume(",")
                    continue
                break
        self.consume(")")
        return args

    def _call_fn(self, fn: str, args: list[Any]) -> Any:
        if fn == "resource.name.startsWith" and len(args) == 1 and isinstance(args[0], str):
            return str(self.ctx.get("resource_name") or "").startswith(args[0])
        if fn == "resource.matchTag" and len(args) == 2 and all(isinstance(a, str) for a in args):
            tags = self.ctx.get("resource_tags") or {}
            if not tags and self.ctx.get("tags_unknown"):
                raise _CelParseError("resource tags unavailable for matchTag evaluation")
            return tags.get(args[0]) == args[1]
        if fn == "resource.matchTagId" and len(args) == 2 and all(isinstance(a, str) for a in args):
            tags = self.ctx.get("resource_tags") or {}
            if not tags and self.ctx.get("tags_unknown"):
                raise _CelParseError("resource tags unavailable for matchTagId evaluation")
            return tags.get(args[0]) == args[1]
        if fn == "timestamp" and len(args) == 1 and isinstance(args[0], str):
            try:
                return _parse_iso_ts(args[0])
            except ValueError as exc:
                raise _CelParseError(f"invalid timestamp literal {args[0]!r}") from exc
        raise _CelParseError(f"unsupported CEL function {fn!r}")


def evaluate_cel_condition(
    condition: IamCondition | None,
    *,
    resource_name: str,
    resource_type: str = "",
    resource_service: str = "",
    resource_tags: dict[str, str] | None = None,
    tags_unknown: bool = False,
    now: datetime | None = None,
) -> tuple[str, str | None]:
    """Return ('TRUE'|'FALSE'|'UNKNOWN', reason_if_unknown)."""
    if condition is None or not condition.expression.strip():
        return "TRUE", None
    expr = condition.expression.strip()
    eff_now = as_utc(now) or utcnow()
    ctx = {
        "resource_name": resource_name,
        "resource_type": resource_type,
        "resource_service": resource_service,
        "resource_tags": resource_tags or {},
        "tags_unknown": tags_unknown,
    }
    try:
        tokens = _tokenize_cel(expr)
        res = _CelEvaluator(tokens, ctx, eff_now).eval_expr()
        return ("TRUE" if res else "FALSE"), None
    except _CelParseError as exc:
        return "UNKNOWN", f"{exc} in expression {expr!r}"


# --------------------------------------------------------------------------- Role & policy matching

def _member_matches(binding: IamBinding, member: str) -> bool:
    for m in binding.members:
        if m == member or m in ("allUsers", "allAuthenticatedUsers"):
            return True
    return False


def _role_grants_permission(
    role_name: str,
    permission: str,
    role_defs: dict[str, RoleDefinition],
) -> tuple[bool | None, bool]:
    """Return (granted_or_None_if_role_unknown, is_custom)."""
    rd = role_defs.get(role_name)
    if rd is None:
        return None, role_name.startswith("projects/") or role_name.startswith("organizations/")
    return permission in rd.included_permissions, rd.custom


def _deny_permission_matches(pattern: str, permission: str) -> bool:
    if pattern == permission:
        return True
    if pattern.endswith("/*") and permission.startswith(pattern[:-2].replace("/", ".") + "."):
        return True
    if pattern.endswith(".*") and permission.startswith(pattern[:-1]):
        return True
    if pattern == "iam.googleapis.com/*.*" and permission.startswith("iam."):
        return True
    if pattern == "storage.googleapis.com/*.*" and permission.startswith("storage."):
        return True
    if pattern == "run.googleapis.com/*.*" and permission.startswith("run."):
        return True
    if pattern == "datastore.googleapis.com/*.*" and permission.startswith("datastore."):
        return True
    # Also support canonical v2 resource permission naming "storage.googleapis.com/objects.get"
    if "/" in pattern:
        svc, perm = pattern.split("/", 1)
        svc_short = svc.split(".", 1)[0]
        canonical = f"{svc_short}.{perm}"
        if canonical == permission or (perm == "*.*" and permission.startswith(f"{svc_short}.")):
            return True
    return False


def _deny_principal_matches(principals: list[str], member: str, email: str) -> bool:
    sa_v2 = f"principal://iam.googleapis.com/projects/-/serviceAccounts/{email}"
    for p in principals:
        if p in ("principalSet://goog/public:all", "principalSet://goog/cloudresourcemanager.googleapis.com/allAuthenticatedUsers", member, sa_v2):
            return True
        if email and p.startswith("principal://iam.googleapis.com/") and p.endswith(f"/serviceAccounts/{email}"):
            return True
    return False


def _service_name_for_resource(res: Resource | None, target_identity: Identity | None) -> str:
    if target_identity is not None:
        return "iam.googleapis.com"
    if res is None:
        return ""
    return {
        "GCS_BUCKET": "storage.googleapis.com",
        "FIRESTORE_DATABASE": "firestore.googleapis.com",
        "CLOUD_RUN_SERVICE": "run.googleapis.com",
    }.get(res.type, "")


def _collect_allow_policies(
    env: Environment,
    target_resource: Resource | None,
    target_identity: Identity | None,
) -> list[tuple[str, IamPolicy | None, bool]]:
    """Collect (scope_label, policy, readable) along GCP resource hierarchy + resource/SA policy."""
    out: list[tuple[str, IamPolicy | None, bool]] = []
    if env.hierarchy:
        for lvl in env.hierarchy:
            out.append((f"{lvl.level_type}:{lvl.resource_name}", lvl.iam_policy, lvl.iam_readable and lvl.ancestry_complete))
    else:
        out.append((f"project:{env.project_id}", env.project_iam_policy, env.discovery_complete))
    if target_resource is not None and target_resource.iam_policy is not None:
        out.append((f"resource:{target_resource.id}", target_resource.iam_policy, True))
    if target_identity is not None and target_identity.iam_policy is not None:
        out.append((f"serviceAccount:{target_identity.id}", target_identity.iam_policy, True))
    return out


def _collect_deny_policies(env: Environment, target_resource: Resource | None) -> list[tuple[str, DenyPolicy]]:
    policies: list[tuple[str, DenyPolicy]] = []
    seen: set[str] = set()
    for lvl in env.hierarchy:
        for dp in lvl.deny_policies:
            if dp.name not in seen:
                seen.add(dp.name)
                policies.append((f"{lvl.level_type}:{dp.name}", dp))
    for dp in env.deny_policies:
        if dp.name not in seen:
            seen.add(dp.name)
            policies.append((f"project:{dp.name}", dp))
    if target_resource is not None:
        for dp in target_resource.deny_policies:
            if dp.name not in seen:
                seen.add(dp.name)
                policies.append((f"resource:{dp.name}", dp))
    return policies


def _pab_resource_allowed(pab: PrincipalAccessBoundaryPolicy, resource_full_name: str, project_id: str) -> bool:
    for rule in pab.rules:
        if rule.effect != "ALLOW":
            continue
        for pat in rule.resources:
            if pat == "*" or pat == resource_full_name or pat == f"//cloudresourcemanager.googleapis.com/projects/{project_id}":
                return True
            if pat.endswith("*") and resource_full_name.startswith(pat[:-1]):
                return True
            if pat.endswith(f"/projects/{project_id}") and f"/projects/{project_id}" in resource_full_name:
                return True
    return False


# --------------------------------------------------------------------------- Main public evaluator

def authorize(
    env: Environment,
    principal_id: str,
    permission: str,
    resource_id: str | None = None,
    *,
    object_name: str | None = None,
    target_identity_id: str | None = None,
    now: datetime | None = None,
) -> Decision:
    """Evaluate a GCP authorization query with tri-state output: ALLOW | DENY | UNKNOWN."""
    ident = env.identity(principal_id) or env.identity_by_email(principal_id)
    if ident is None:
        return Decision(
            decision=UNKNOWN,
            reason_code="unknown_principal",
            principal=principal_id,
            permission=permission,
            resource=target_identity_id or resource_id or "",
            uncertainty_reasons=[f"Principal {principal_id!r} was not discovered in environment."],
            reasoning=[f"Principal {principal_id!r} absent from twin."],
        )

    target_identity = env.identity(target_identity_id) if target_identity_id else None
    target_resource = env.resource(resource_id) if resource_id and not target_identity_id else None
    if resource_id and resource_id.startswith("sa:") and target_identity is None:
        target_identity = env.identity(resource_id[3:])
    elif resource_id and target_identity is None and target_resource is None:
        target_identity = env.identity(resource_id)

    target_label = target_identity.id if target_identity else (target_resource.id if target_resource else (resource_id or env.project_id))
    full_res_name = (
        target_identity.resource_name
        if target_identity
        else (
            f"{target_resource.resource_name}/objects/{object_name}"
            if (target_resource and target_resource.type == "GCS_BUCKET" and object_name)
            else (target_resource.resource_name if target_resource else f"//cloudresourcemanager.googleapis.com/projects/{env.project_id}")
        )
    )
    res_type = "iam.googleapis.com/ServiceAccount" if target_identity else (target_resource.type if target_resource else "Project")
    res_service = _service_name_for_resource(target_resource, target_identity)
    res_tags = target_resource.tags if target_resource else target_identity.labels if target_identity else {}

    dec = Decision(principal=ident.id, permission=permission, resource=target_label)

    # 1. Service account disabled check
    if ident.disabled:
        dec.decision = DENY
        dec.reason_code = "disabled_identity"
        dec.reasoning.append(f"Service account {ident.email} is disabled.")
        return dec

    # If target of impersonation is disabled, minting tokens for it fails
    if target_identity is not None and target_identity.disabled and permission.startswith("iam.serviceAccounts."):
        dec.decision = DENY
        dec.reason_code = "disabled_target_identity"
        dec.reasoning.append(f"Target service account {target_identity.email} is disabled; impersonation denied.")
        return dec

    role_defs = {**builtin_role_definitions(), **env.role_definitions}
    member = ident.member

    # 2. Check IAM Deny v2 policies first (explicit deny beats allow bindings)
    for label, dp in _collect_deny_policies(env, target_resource):
        dec.deny_policies_evaluated.append(label)
        for rule in dp.rules:
            if not _deny_principal_matches(rule.denied_principals, member, ident.email):
                continue
            if _deny_principal_matches(rule.exception_principals, member, ident.email):
                continue
            perm_hit = any(_deny_permission_matches(pat, permission) for pat in rule.denied_permissions)
            perm_exc = any(_deny_permission_matches(pat, permission) for pat in rule.exception_permissions)
            if not perm_hit or perm_exc:
                continue
            cond_state, cond_err = evaluate_cel_condition(
                rule.denial_condition,
                resource_name=full_res_name,
                resource_type=res_type,
                resource_service=res_service,
                resource_tags=res_tags,
                now=now,
            )
            if cond_state == "TRUE":
                dec.decision = DENY
                dec.reason_code = "explicit_deny_policy"
                dec.reasoning.append(f"Explicitly denied by IAM Deny policy {dp.name}.")
                return dec
            if cond_state == "UNKNOWN":
                dec.unsupported_conditions.append(cond_err or "unknown deny condition")
                dec.uncertainty_reasons.append(f"Deny policy {dp.name} condition cannot be evaluated cleanly: {cond_err}")

    # 3. Check Principal Access Boundary (PAB) policies
    applicable_pabs = [pab for pab in env.pab_policies if member in pab.applicable_members or ident.email in pab.applicable_members]
    dec.pab_policies_evaluated.extend(pab.name for pab in applicable_pabs)
    # Applicable PABs are additive: any one can make a resource eligible.
    if applicable_pabs and not any(_pab_resource_allowed(pab, full_res_name, env.project_id) for pab in applicable_pabs):
        dec.decision = DENY
        dec.reason_code = "pab_restricted"
        dec.reasoning.append("Resource is outside every applicable Principal Access Boundary policy.")
        return dec

    # 4. Organization constraint applicability
    if env.ancestry_status == "standalone_no_org":
        dec.org_constraints_evaluated.append("NOT_APPLICABLE (standalone project, no org parent)")
    else:
        for oc in env.org_policies:
            dec.org_constraints_evaluated.append(oc.constraint)
            if oc.constraint in ("constraints/iam.disableServiceAccountCreation", "constraints/iam.disableServiceAccountKeyCreation") and oc.enforced:
                dec.reasoning.append(f"Org policy {oc.constraint} is configuration-level and does not grant/revoke {permission}.")

    allow_matched = False
    unknown_binding = False

    # 5. Service-specific authorization guardrails
    if target_resource is not None and target_resource.type == "GCS_BUCKET":
        if not target_resource.uniform_bucket_level_access:
            unknown_binding = True
            dec.uncertainty_reasons.append(
                f"Bucket {target_resource.name} has Uniform Bucket-Level Access disabled; legacy object ACLs cannot be ignored."
            )
        if member in ("allUsers", "allAuthenticatedUsers") and target_resource.public_access_prevention == "enforced":
            dec.decision = DENY
            dec.reason_code = "public_access_prevented"
            dec.reasoning.append("Cloud Storage publicAccessPrevention=enforced blocks public principals.")
            return dec

    if target_resource is not None and target_resource.type == "CLOUD_RUN_SERVICE" and permission == "run.routes.invoke":
        if not target_resource.invoker_iam_checked:
            unknown_binding = True
            dec.uncertainty_reasons.append(
                f"Cloud Run service {target_resource.name} does not enforce Invoker IAM check (unauthenticated exposure risk)."
            )

    if target_resource is not None and target_resource.type == "FIRESTORE_DATABASE":
        dec.reasoning.append("Firestore evaluated using server-side database/project IAM (Security Rules do not restrict Admin SDK access).")

    # 6. Collect & evaluate IAM Allow policies across hierarchy + resource/SA
    for scope_label, policy, readable in _collect_allow_policies(env, target_resource, target_identity):
        if not readable:
            unknown_binding = True
            dec.uncertainty_reasons.append(f"IAM policy at {scope_label} unreadable or hierarchy incomplete.")
            continue
        if policy is None:
            continue
        for binding in policy.bindings:
            if not _member_matches(binding, member):
                continue
            # Explicit IAM rule check: actAs must NOT satisfy impersonation token permissions
            if permission in ("iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.getOpenIdToken") and binding.role == "roles/iam.serviceAccountUser":
                dec.reasoning.append("roles/iam.serviceAccountUser (actAs) does not permit minting tokens.")
                continue
            granted, is_custom = _role_grants_permission(binding.role, permission, role_defs)
            if granted is None:
                unknown_binding = True
                dec.uncertainty_reasons.append(f"Role {binding.role} permission expansion unavailable.")
                continue
            if not granted:
                continue
            cond_state, cond_err = evaluate_cel_condition(
                binding.condition,
                resource_name=full_res_name,
                resource_type=res_type,
                resource_service=res_service,
                resource_tags=res_tags,
                now=now,
            )
            if cond_state == "TRUE":
                allow_matched = True
                dec.applicable_roles.append({"role": binding.role, "resource_scope": scope_label, "custom": is_custom})
                dec.matched_bindings.append(f"{scope_label}:{binding.role}")
                dec.reasoning.append(f"{binding.role} at {scope_label} grants {permission}.")
            elif cond_state == "UNKNOWN":
                unknown_binding = True
                dec.unsupported_conditions.append(cond_err or "unsupported binding condition")
                dec.uncertainty_reasons.append(f"Conditional binding {binding.role} on {scope_label} could not be evaluated: {cond_err}")

    # 7. Discovery / Guardrail uncertainty check before finalizing ALLOW
    if not env.discovery_complete or env.discovery_status in ("partial", "failed", "unknown"):
        dec.uncertainty_reasons.append(f"Discovery status is {env.discovery_status}; missing bindings or deny policies possible.")

    if env.guardrail_visibility in ("unavailable", "partial", "unknown"):
        dec.uncertainty_reasons.append("Applicable deny or ancestor policy visibility is incomplete.")

    if dec.uncertainty_reasons or unknown_binding:
        # In GCP, if an explicit deny rule condition was UNKNOWN OR an applicable guardrail/role expansion was unknown,
        # we preserve UNKNOWN rather than assuming unconditional ALLOW (or assuming absence of deny).
        if allow_matched and not dec.unsupported_conditions and not unknown_binding and env.guardrail_visibility != "unavailable":
            # Only non-blocking advisory (e.g. UBLA disabled could add more access, not remove existing binding, wait - UBLA warning stays uncertain if requested)
            pass
        if unknown_binding or dec.unsupported_conditions or env.guardrail_visibility in ("unavailable", "partial", "unknown") or not env.discovery_complete or env.discovery_status != "complete":
            dec.decision = UNKNOWN
            dec.reason_code = "unsupported_condition" if dec.unsupported_conditions else "incomplete_discovery"
            return dec

    if allow_matched:
        dec.decision = ALLOW
        dec.reason_code = "allowed_by_iam_binding"
        return dec

    dec.decision = DENY
    dec.reason_code = "implicit_deny_no_binding"
    dec.reasoning.append(f"No applicable IAM binding grants {permission} to {ident.email} on {target_label}.")
    return dec


def authorize_any(
    env: Environment,
    principal_id: str,
    permission: str,
    resource_id: str,
    *,
    object_names: list[str] | None = None,
    now: datetime | None = None,
) -> tuple[str, list[str], list[str], Decision | None]:
    """Evaluate ALLOW if any target object/resource is allowed; else UNKNOWN if uncertain; else DENY."""
    targets = object_names if object_names else [None]
    allowed_targets: list[str] = []
    bindings: list[str] = []
    any_unknown = False
    last_dec: Decision | None = None
    res = env.resource(resource_id)
    for obj in targets:
        d = authorize(env, principal_id, permission, resource_id, object_name=obj, now=now)
        last_dec = d
        if d.decision == ALLOW:
            allowed_targets.append(f"gs://{res.name}/{obj}" if (res and res.type == "GCS_BUCKET" and obj) else (res.resource_name if res else resource_id))
            bindings.extend(d.matched_bindings)
        elif d.decision == UNKNOWN:
            any_unknown = True
            bindings.extend(d.uncertainty_reasons)
    if allowed_targets:
        return ALLOW, sorted(set(bindings)), allowed_targets, last_dec
    if any_unknown:
        return UNKNOWN, sorted(set(bindings)), [], last_dec
    return DENY, sorted(set(bindings)), [], last_dec
