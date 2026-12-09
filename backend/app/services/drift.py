"""Configuration drift detection: compares the discovered lab configuration with the approved baseline.

Event delivery can miss changes (delayed, unsupported region path, trail gaps). Drift detection is state-based: every
non-approved inline policy, changed trust policy or bucket policy becomes a synthetic CloudTrail-shaped record that
flows through the normal pipeline (R03). The actor is unknown; the record is labelled data_source "drift".
"""
from __future__ import annotations

import hashlib
import json

from ..core.lab_model import (REMEDIABLE_IDENTITIES, REMEDIABLE_RESOURCES, approved_policies, approved_resource_policy,
                              approved_trust, containment_prefix, utcnow)
from . import incident_service as inc
from .runtime import Runtime


def _record(env, event_name: str, params: dict, key: str) -> dict:
    digest = hashlib.sha256((event_name + key + json.dumps(params, sort_keys=True)).encode()).hexdigest()[:20]
    source = "s3.amazonaws.com" if "Bucket" in event_name else "iam.amazonaws.com"
    return {"eventVersion": "drift", "eventID": f"drift-{digest}", "eventTime": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": source, "eventName": event_name, "awsRegion": env.region, "recipientAccountId": env.account_id,
            "userIdentity": {"type": "Unknown"}, "sourceIPAddress": None, "requestParameters": params,
            "additionalEventData": {"detectedBy": "configuration-drift"}}


def drift_records(env, lab) -> list[dict]:
    out = []
    prefix = containment_prefix()
    for target in sorted(REMEDIABLE_IDENTITIES):
        ident = env.identity(target)
        if ident is None:
            continue
        is_user = ident.type == "IAM_USER"
        who = {"userName": ident.name} if is_user else {"roleName": ident.name}
        approved = approved_policies(lab, target)
        current = {p.name: p.document for p in ident.policies if p.kind == "inline"}
        for name, doc in current.items():
            if name.startswith(prefix) or approved.get(name) == doc:
                continue
            out.append(_record(env, "PutUserPolicy" if is_user else "PutRolePolicy",
                               {**who, "policyName": name, "policyDocument": json.dumps(doc)}, target))
        for name in approved:
            if name not in current:
                out.append(_record(env, "DeleteUserPolicy" if is_user else "DeleteRolePolicy", {**who, "policyName": name}, target))
        trust = approved_trust(lab, target)
        if not is_user and trust is not None and ident.trust_policy != trust:
            out.append(_record(env, "UpdateAssumeRolePolicy", {**who, "policyDocument": json.dumps(ident.trust_policy)}, target))
    for bucket in sorted(REMEDIABLE_RESOURCES):
        res = env.resource(bucket)
        approved = approved_resource_policy(lab, bucket)
        if res is not None and approved is not None and res.resource_policy != approved:
            out.append(_record(env, "PutBucketPolicy", {"bucketName": res.name, "bucketPolicy": res.resource_policy}, bucket))
    return out


def check_drift(rt: Runtime) -> dict:
    env = rt.environment_unlocked()  # never block approvals/remediation/reset behind a background discovery
    records = drift_records(env, rt.lab)
    result = inc.ingest_records(rt, records, "drift") if records else {"stored": 0, "incidents_created": [], "incidents_updated": []}
    rt.monitor["last_drift_check"] = utcnow().isoformat()
    rt.monitor["drift_findings"] = len(records)
    return {"drift_findings": len(records), **{k: result.get(k) for k in ("stored", "incidents_created", "incidents_updated")},
            "items": [{"event": r["eventName"], "target": r["requestParameters"].get("userName") or r["requestParameters"].get("roleName")
                       or r["requestParameters"].get("bucketName"), "policy": r["requestParameters"].get("policyName")} for r in records]}
