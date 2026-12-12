"""Change operations: apply to an environment copy, compute inverses and revisions.

The same ChangeOp list is (a) applied to a deep copy during simulation,
(b) applied to the fixture lab state during fixture remediation and
(c) translated into Boto3 calls during live AWS remediation.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta

from ..schemas import ChangeOp, Environment, Policy
from .lab_model import LabMap, approved_policies, approved_resource_policy, approved_trust, containment_prefix


class ChangeError(ValueError):
    pass


def results_match_operations(ops: list[ChangeOp], results, expected_status: str = "applied") -> bool:
    """Every ordered operation must have one matching adapter result with the expected status."""
    return (isinstance(results, list) and len(results) == len(ops)
            and all(isinstance(result, dict) and result.get("status") == expected_status
                    and result.get("op") == op.op and result.get("target") == op.target
                    and result.get("policy_name") == op.policy_name
                    for op, result in zip(ops, results)))


REVISION_EXCLUDE_IDENTITY = {"last_used"}  # discovery/usage timestamps are not authorization state


def revision_payload(env: Environment) -> dict:
    """Every authorization-relevant fact of the environment (and nothing time-of-discovery dependent).

    Identity, trust and resource policies, credentials/keys, permissions boundaries, SCPs/guardrails, tags (ABAC) and
    exposure, Lambda execution roles and data exposure, service dependencies/criticality and the clients-running flag.
    """
    identities = [i.model_dump(mode="json", exclude=REVISION_EXCLUDE_IDENTITY) for i in sorted(env.identities, key=lambda i: i.id)]
    for ident in identities:
        ident["policies"] = sorted(ident["policies"], key=lambda p: (p.get("kind") or "", p["name"]))
        ident["access_keys"] = sorted(({k: v for k, v in key.items() if k not in ("last_used", "created")}
                                       for key in ident.get("access_keys") or []), key=lambda k: k.get("access_key_id") or "")
    resources = [r.model_dump(mode="json") for r in sorted(env.resources, key=lambda r: r.id)]
    services = [s.model_dump(mode="json") for s in sorted(env.services, key=lambda s: s.id)]
    return {"account_id": env.account_id, "identities": identities, "resources": resources, "services": services,
            "services_running": env.services_running,
            "scps": sorted((p.model_dump(mode="json") for p in env.scps), key=lambda p: p["name"])}


def environment_revision(env: Environment) -> str:
    """Content hash of all authorization-relevant configuration (ignores discovery timestamps)."""
    payload = revision_payload(env)
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode()).hexdigest()[:16]


def apply_ops(env: Environment, ops: list[ChangeOp]) -> Environment:
    """Return a NEW environment with the operations applied. Never mutates the input."""
    new = env.model_copy(deep=True)
    for op in ops:
        if op.op == "put_resource_policy":
            res = new.resource(op.target)
            if res is None or op.document is None:
                raise ChangeError("put_resource_policy requires a known resource and a document")
            res.resource_policy = op.document
            continue
        ident = new.identity(op.target)
        if ident is None:
            raise ChangeError(f"unknown identity {op.target}")
        if op.op == "put_inline_policy":
            if not op.policy_name or op.document is None:
                raise ChangeError("put_inline_policy requires policy_name and document")
            ident.policies = [p for p in ident.policies if not (p.kind == "inline" and p.name == op.policy_name)]
            ident.policies.append(Policy(name=op.policy_name, document=op.document))
        elif op.op == "delete_inline_policy":
            ident.policies = [p for p in ident.policies if not (p.kind == "inline" and p.name == op.policy_name)]
        elif op.op == "set_access_key_status":
            key = next((k for k in ident.access_keys if k.access_key_id == op.access_key_id), None)
            if key is None:
                raise ChangeError(f"access key not found on {op.target}")
            key.status = op.status
        elif op.op == "put_trust_policy":
            if ident.type != "IAM_ROLE" or op.document is None:
                raise ChangeError("put_trust_policy requires a role and a document")
            ident.trust_policy = op.document
    return new


def snapshot_targets(env: Environment, ops: list[ChangeOp]) -> dict:
    """Capture the previous state of everything the ops touch (no credential material)."""
    snap: dict = {"policies": [], "access_keys": [], "trust_policies": [], "resource_policies": []}
    for op in ops:
        if op.op == "put_resource_policy":
            res = env.resource(op.target)
            if res is None:
                raise ChangeError(f"unknown resource {op.target}")
            snap["resource_policies"].append({"target": op.target, "document": res.resource_policy})
            continue
        ident = env.identity(op.target)
        if ident is None:
            raise ChangeError(f"unknown identity {op.target}")
        if op.op in ("put_inline_policy", "delete_inline_policy"):
            prev = ident.inline(op.policy_name)
            entry = {"target": op.target, "policy_name": op.policy_name, "document": prev.document if prev else None}
            if entry not in snap["policies"]:
                snap["policies"].append(entry)
        elif op.op == "put_trust_policy":
            snap["trust_policies"].append({"target": op.target, "document": ident.trust_policy})
        else:
            key = next((k for k in ident.access_keys if k.access_key_id == op.access_key_id), None)
            snap["access_keys"].append({"target": op.target, "access_key_id": op.access_key_id, "status": key.status if key else None})
    return snap


def inverse_ops(snapshot: dict) -> list[ChangeOp]:
    ops: list[ChangeOp] = []
    for p in snapshot.get("policies", []):
        if p["document"] is None:
            ops.append(ChangeOp(op="delete_inline_policy", target=p["target"], policy_name=p["policy_name"],
                                description=f"Remove {p['policy_name']} (did not exist before)"))
        else:
            ops.append(ChangeOp(op="put_inline_policy", target=p["target"], policy_name=p["policy_name"], document=p["document"],
                                description=f"Restore previous {p['policy_name']}"))
    for r in snapshot.get("resource_policies", []):
        if r["document"] is not None:
            ops.append(ChangeOp(op="put_resource_policy", target=r["target"], document=r["document"],
                                description="Restore previous bucket policy"))
    for t in snapshot.get("trust_policies", []):
        if t["document"] is not None:
            ops.append(ChangeOp(op="put_trust_policy", target=t["target"], document=t["document"],
                                description="Restore previous role trust policy"))
    for k in snapshot.get("access_keys", []):
        if k["status"]:
            ops.append(ChangeOp(op="set_access_key_status", target=k["target"], access_key_id=k["access_key_id"], status=k["status"],
                                description=f"Restore access key status to {k['status']}"))
    return ops


def restore_policy_ops(env: Environment, lab: LabMap, target: str, keep_containment: bool = True) -> list[ChangeOp]:
    """Ops that make the target's inline policies equal the approved baseline."""
    ident = env.identity(target)
    if ident is None:
        raise ChangeError(f"unknown identity {target}")
    approved = approved_policies(lab, target)
    ops = []
    trust = approved_trust(lab, target)
    if ident.type == "IAM_ROLE" and trust is not None and ident.trust_policy != trust:
        ops.append(ChangeOp(op="put_trust_policy", target=target, document=trust,
                            description="Restore approved role trust policy"))
    for name, doc in approved.items():
        current = ident.inline(name)
        if current is None or current.document != doc:
            ops.append(ChangeOp(op="put_inline_policy", target=target, policy_name=name, document=doc,
                                description=f"Restore approved least-privilege policy {name}"))
    prefix = containment_prefix()
    for p in ident.policies:
        if p.kind != "inline" or p.name in approved:
            continue
        if keep_containment and p.name.startswith(prefix):
            continue
        ops.append(ChangeOp(op="delete_inline_policy", target=target, policy_name=p.name,
                            description=f"Remove non-approved inline policy {p.name}"))
    return ops


def deny_policy(statements: list[dict]) -> dict:
    return {"Version": "2012-10-17", "Statement": statements}


def revoke_sessions_statement(before: datetime) -> dict:
    """Same shape as the AWS 'revoke active sessions' policy (AWSRevokeOlderSessions).

    The policy timestamp has whole-second precision. A cutoff with a fractional second is rounded UP: flooring it would
    leave a known dangerous session issued earlier in that same second unaffected (its issue time would not be
    DateLessThan the floored value). Rounding up only extends the deny to sessions issued < 1 s after the cutoff."""
    if before.microsecond:
        before = before.replace(microsecond=0) + timedelta(seconds=1)
    return {"Sid": "RevokeOlderSessions", "Effect": "Deny", "Action": ["*"], "Resource": ["*"],
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": before.strftime("%Y-%m-%dT%H:%M:%SZ")}}}


def restore_resource_policy_ops(env: Environment, lab: LabMap, target: str) -> list[ChangeOp]:
    """Ops that make a remediable bucket's policy equal the approved template."""
    res = env.resource(target)
    approved = approved_resource_policy(lab, target)
    if res is None or approved is None or res.resource_policy == approved:
        return []
    return [ChangeOp(op="put_resource_policy", target=target, document=approved,
                     description="Restore the approved bucket policy (removes non-approved grants)")]


def describe_op(op: ChangeOp, env: Environment) -> dict:
    """Human-reviewable diff for one op."""
    if op.op == "put_resource_policy":
        res = env.resource(op.target)
        return {"op": op.op, "target": op.target, "target_arn": res.arn if res else None, "policy_name": "bucket policy",
                "access_key_id": None, "description": op.description, "before": res.resource_policy if res else None,
                "after": op.document}
    ident = env.identity(op.target)
    before = None
    after = None
    if op.op in ("put_inline_policy", "delete_inline_policy") and ident:
        prev = ident.inline(op.policy_name)
        before = prev.document if prev else None
        after = op.document if op.op == "put_inline_policy" else None
    elif op.op == "put_trust_policy" and ident:
        before, after = ident.trust_policy, op.document
    elif op.op == "set_access_key_status" and ident:
        key = next((k for k in ident.access_keys if k.access_key_id == op.access_key_id), None)
        before = key.status if key else None
        after = op.status
    return {"op": op.op, "target": op.target, "target_arn": ident.arn if ident else None,
            "policy_name": op.policy_name, "access_key_id": mask_key(op.access_key_id),
            "description": op.description, "before": before, "after": after}


def mask_key(key_id: str | None) -> str | None:
    if not key_id:
        return None
    return key_id[:4] + "*" * max(0, len(key_id) - 8) + key_id[-4:]
