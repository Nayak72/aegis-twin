"""GCP change operations: apply to environment copies, snapshot before/after, compute inverses and revisions."""
from __future__ import annotations

import hashlib
import json

from ..schemas import ChangeOp, DenyPolicy, Environment, IamBinding, IamPolicy
from .lab_model import (
    LabMap,
    approved_project_bindings,
    approved_resource_bindings,
    approved_sa_bindings,
    containment_prefix,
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
            and result.get("role") == op.role
            and result.get("member") == op.member
            for op, result in zip(ops, results)
        )
    )


REVISION_EXCLUDE_IDENTITY = {"last_used"}


def _clean_policy_for_rev(policy: dict | None) -> dict | None:
    if policy is None:
        return None
    d = dict(policy)
    d.pop("etag", None)
    d["bindings"] = sorted(
        (
            {
                **b,
                "members": sorted(set(b.get("members") or [])),
            }
            for b in d.get("bindings") or []
        ),
        key=lambda x: (x.get("role") or "", json.dumps(x.get("condition") or {}, sort_keys=True)),
    )
    return d


def revision_payload(env: Environment) -> dict:
    """Every authorization-relevant fact of the GCP environment (ignoring discovery timestamps and volatile etags)."""
    identities = []
    for i in sorted(env.identities, key=lambda x: x.id):
        d = i.model_dump(mode="json", exclude=REVISION_EXCLUDE_IDENTITY)
        d["iam_policy"] = _clean_policy_for_rev(d.get("iam_policy"))
        identities.append(d)
    resources = []
    for r in sorted(env.resources, key=lambda x: x.id):
        d = r.model_dump(mode="json")
        d["iam_policy"] = _clean_policy_for_rev(d.get("iam_policy"))
        resources.append(d)
    services = [s.model_dump(mode="json") for s in sorted(env.services, key=lambda s: s.id)]
    return {
        "environment_id": env.environment_id,
        "project_id": env.project_id,
        "project_number": env.project_number,
        "identities": identities,
        "resources": resources,
        "services": services,
        "services_running": env.services_running,
        "project_iam_policy": _clean_policy_for_rev(env.project_iam_policy.model_dump(mode="json")),
        "deny_policies": sorted((dp.model_dump(mode="json", exclude={"etag"}) for dp in env.deny_policies), key=lambda p: p["name"]),
        "pab_policies": sorted((p.model_dump(mode="json") for p in env.pab_policies), key=lambda p: p["name"]),
        "org_policies": sorted((o.model_dump(mode="json") for o in env.org_policies), key=lambda o: o["constraint"]),
        "guardrail_visibility": env.guardrail_visibility,
        "ancestry_status": env.ancestry_status,
        "discovery_complete": env.discovery_complete,
    }


def environment_revision(env: Environment) -> str:
    payload = revision_payload(env)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _get_target_policy(env: Environment, target: str, target_type: str) -> IamPolicy:
    if target_type == "project" or target == "project":
        return env.project_iam_policy
    if target_type == "service_account":
        ident = env.identity(target)
        if ident is None:
            raise ChangeError(f"unknown service account {target}")
        if ident.iam_policy is None:
            ident.iam_policy = IamPolicy(version=3, etag=f"sim-sa-{target}", bindings=[])
        return ident.iam_policy
    res = env.resource(target)
    if res is None:
        raise ChangeError(f"unknown resource {target}")
    if res.iam_policy is None:
        res.iam_policy = IamPolicy(version=3, etag=f"sim-res-{target}", bindings=[])
    return res.iam_policy


def _cond_key(cond) -> str:
    return json.dumps(cond.model_dump(mode="json") if cond else None, sort_keys=True)


def _bump_etag(policy: IamPolicy) -> None:
    digest = hashlib.sha256(json.dumps([b.model_dump(mode="json") for b in policy.bindings], sort_keys=True).encode()).hexdigest()[:10]
    policy.etag = f"sim-{digest}"


def apply_ops(env: Environment, ops: list[ChangeOp]) -> Environment:
    """Return a NEW deep-copied Environment with the GCP ChangeOps applied. Never mutates input."""
    new = env.model_copy(deep=True)
    for op in ops:
        if op.op == "set_service_account_enabled":
            ident = new.identity(op.target)
            if ident is None or op.enabled is None:
                raise ChangeError("set_service_account_enabled requires a known identity and enabled bool")
            ident.disabled = not bool(op.enabled)
            continue

        if op.op == "put_deny_policy_rule":
            if op.deny_policy is None:
                raise ChangeError("put_deny_policy_rule requires deny_policy")
            new.deny_policies = [p for p in new.deny_policies if p.name != op.deny_policy.name]
            new.deny_policies.append(op.deny_policy.model_copy(deep=True))
            continue

        if op.op == "delete_deny_policy_rule":
            name = (op.deny_policy.name if op.deny_policy else None) or op.resource_name
            new.deny_policies = [p for p in new.deny_policies if p.name != name]
            continue

        policy = _get_target_policy(new, op.target, op.target_type)
        if op.op == "add_iam_binding_member":
            if not op.role or not op.member:
                raise ChangeError("add_iam_binding_member requires role and member")
            ckey = _cond_key(op.condition)
            matched = next((b for b in policy.bindings if b.role == op.role and _cond_key(b.condition) == ckey), None)
            if matched is None:
                policy.bindings.append(IamBinding(role=op.role, members=[op.member], condition=op.condition))
            elif op.member not in matched.members:
                matched.members.append(op.member)
                matched.members.sort()
            _bump_etag(policy)
        elif op.op == "remove_iam_binding_member":
            if not op.role or not op.member:
                raise ChangeError("remove_iam_binding_member requires role and member")
            ckey = _cond_key(op.condition)
            kept: list[IamBinding] = []
            for b in policy.bindings:
                if b.role == op.role and _cond_key(b.condition) == ckey:
                    remaining = [m for m in b.members if m != op.member]
                    if remaining:
                        kept.append(IamBinding(role=b.role, members=remaining, condition=b.condition))
                else:
                    kept.append(b)
            policy.bindings = kept
            _bump_etag(policy)
        elif op.op == "restore_iam_policy_bindings":
            if op.bindings is None:
                raise ChangeError("restore_iam_policy_bindings requires bindings")
            policy.bindings = [b.model_copy(deep=True) for b in op.bindings]
            _bump_etag(policy)
    return new


def snapshot_targets(env: Environment, ops: list[ChangeOp]) -> dict:
    """Capture the exact previous state of targeted policies and service accounts (never bearer tokens)."""
    snap: dict = {"iam_policies": [], "service_accounts": [], "deny_policies": []}
    seen_pol: set[tuple[str, str]] = set()
    seen_sa: set[str] = set()
    for op in ops:
        if op.op == "set_service_account_enabled":
            if op.target not in seen_sa:
                seen_sa.add(op.target)
                ident = env.identity(op.target)
                if ident is None:
                    raise ChangeError(f"unknown service account {op.target}")
                snap["service_accounts"].append(
                    {
                        "target": op.target,
                        "resource_name": ident.resource_name,
                        "disabled": ident.disabled,
                    }
                )
        elif op.op in ("put_deny_policy_rule", "delete_deny_policy_rule"):
            name = (op.deny_policy.name if op.deny_policy else None) or op.resource_name
            existing = next((p for p in env.deny_policies if p.name == name), None)
            snap["deny_policies"].append(
                {"name": name, "deny_policy": existing.model_dump(mode="json") if existing else None}
            )
        else:
            key = (op.target_type, op.target)
            if key not in seen_pol:
                seen_pol.add(key)
                pol = _get_target_policy(env, op.target, op.target_type)
                snap["iam_policies"].append(
                    {
                        "target": op.target,
                        "target_type": op.target_type,
                        "resource_name": op.resource_name,
                        "etag": pol.etag,
                        "bindings": [b.model_dump(mode="json") for b in pol.bindings],
                    }
                )
    return snap


def inverse_ops(snapshot: dict) -> list[ChangeOp]:
    """Compute exact pre-remediation rollback operations from a captured snapshot."""
    ops: list[ChangeOp] = []
    for sa in snapshot.get("service_accounts", []):
        ops.append(
            ChangeOp(
                op="set_service_account_enabled",
                target=sa["target"],
                target_type="service_account",
                resource_name=sa.get("resource_name", ""),
                enabled=not bool(sa["disabled"]),
                description=f"Restore service account {sa['target']} enabled={not bool(sa['disabled'])}",
            )
        )
    for pol in snapshot.get("iam_policies", []):
        bindings = [IamBinding(**b) for b in pol.get("bindings", [])]
        ops.append(
            ChangeOp(
                op="restore_iam_policy_bindings",
                target=pol["target"],
                target_type=pol["target_type"],
                resource_name=pol.get("resource_name", ""),
                bindings=bindings,
                expected_etag=pol.get("etag", ""),
                description=f"Restore pre-remediation IAM bindings on {pol['target']}",
            )
        )
    for dp in snapshot.get("deny_policies", []):
        if dp.get("deny_policy") is None:
            ops.append(
                ChangeOp(
                    op="delete_deny_policy_rule",
                    target="project",
                    target_type="deny_policy",
                    resource_name=dp["name"],
                    description=f"Remove added deny policy {dp['name']}",
                )
            )
        else:
            ops.append(
                ChangeOp(
                    op="put_deny_policy_rule",
                    target="project",
                    target_type="deny_policy",
                    deny_policy=DenyPolicy(**dp["deny_policy"]),
                    description=f"Restore previous deny policy {dp['name']}",
                )
            )
    return ops


def _diff_binding_ops(
    target: str,
    target_type: str,
    resource_name: str,
    current_pol: IamPolicy | None,
    approved_bindings: list[IamBinding],
    lab_members: set[str],
) -> list[ChangeOp]:
    """Compute read-modify-write add/remove member ops restricted strictly to lab-managed principals.
    Never strips non-lab system bindings, logging sinks, or Google-managed service agents."""
    cur_bindings = current_pol.bindings if current_pol else []
    etag = current_pol.etag if current_pol else ""
    cur_pairs: set[tuple[str, str]] = {
        (b.role, m) for b in cur_bindings for m in b.members if m in lab_members and b.condition is None
    }
    app_pairs: set[tuple[str, str]] = {
        (b.role, m) for b in approved_bindings for m in b.members if m in lab_members and b.condition is None
    }
    ops: list[ChangeOp] = []
    for role, member in sorted(app_pairs - cur_pairs):
        ops.append(
            ChangeOp(
                op="add_iam_binding_member",
                target=target,
                target_type=target_type,
                resource_name=resource_name,
                role=role,
                member=member,
                expected_etag=etag,
                description=f"Restore approved {role} binding for {member} on {target}",
            )
        )
    for role, member in sorted(cur_pairs - app_pairs):
        ops.append(
            ChangeOp(
                op="remove_iam_binding_member",
                target=target,
                target_type=target_type,
                resource_name=resource_name,
                role=role,
                member=member,
                expected_etag=etag,
                description=f"Remove unapproved {role} binding for {member} on {target}",
            )
        )
    return ops


def restore_policy_ops(
    env: Environment,
    lab: LabMap,
    target: str,
    *,
    keep_containment: bool = False,
) -> list[ChangeOp]:
    """Generate baseline-restoration ops for a logical identity or resource."""
    lab_members = {lab.member(i.id) for i in env.identities if not i.protected or i.id == "document"}
    # Protect controller member bindings completely from unapproved removals on project level;
    # for individual resources/SAs, track managed scenario principals:
    managed_members = {lab.member(lid) for lid in ("reports", "analytics", "document-caller", "document")}

    if target == "project":
        return _diff_binding_ops(
            "project",
            "project",
            f"projects/{env.project_id}",
            env.project_iam_policy,
            approved_project_bindings(lab),
            managed_members,
        )

    ident = env.identity(target)
    if ident is not None:
        return _diff_binding_ops(
            target,
            "service_account",
            ident.resource_name,
            ident.iam_policy,
            approved_sa_bindings(lab, target),
            managed_members,
        )

    res = env.resource(target)
    if res is not None:
        ttype = "bucket" if res.type == "GCS_BUCKET" else ("cloud_run" if res.type == "CLOUD_RUN_SERVICE" else "project")
        return _diff_binding_ops(
            target,
            ttype,
            res.resource_name,
            res.iam_policy,
            approved_resource_bindings(lab, target),
            managed_members,
        )
    raise ChangeError(f"unknown baseline restoration target {target}")


def restore_containment_deny_ops(env: Environment) -> list[ChangeOp]:
    prefix = containment_prefix()
    ops: list[ChangeOp] = []
    for dp in env.deny_policies:
        if dp.display_name.startswith(prefix) or dp.name.startswith(prefix):
            ops.append(
                ChangeOp(
                    op="delete_deny_policy_rule",
                    target="project",
                    target_type="deny_policy",
                    resource_name=dp.name,
                    expected_etag=dp.etag,
                    description=f"Remove containment deny policy {dp.name}",
                )
            )
    return ops


def describe_op(op: ChangeOp, env: Environment) -> dict:
    """Human-reviewable structured description of one GCP configuration op."""
    ident = env.identity(op.target) if op.target_type == "service_account" else None
    res = env.resource(op.target) if op.target_type in ("bucket", "cloud_run") else None
    target_arn = ident.resource_name if ident else (res.resource_name if res else f"projects/{env.project_id}")
    before = op.expected_previous
    after = op.proposed_new
    if before is None and after is None:
        if op.op == "set_service_account_enabled" and ident:
            before = {"disabled": ident.disabled}
            after = {"disabled": not bool(op.enabled)}
        elif op.op in ("add_iam_binding_member", "remove_iam_binding_member"):
            before = {"present": op.op == "remove_iam_binding_member", "role": op.role, "member": op.member}
            after = {"present": op.op == "add_iam_binding_member", "role": op.role, "member": op.member}
        elif op.op == "restore_iam_policy_bindings":
            pol = _get_target_policy(env, op.target, op.target_type)
            before = [b.model_dump(mode="json") for b in pol.bindings]
            after = [b.model_dump(mode="json") for b in (op.bindings or [])]
    return {
        "op": op.op,
        "target": op.target,
        "target_type": op.target_type,
        "target_resource": op.resource_name or target_arn,
        "role": op.role,
        "member": op.member,
        "expected_etag": op.expected_etag,
        "description": op.description,
        "before": before,
        "after": after,
    }
