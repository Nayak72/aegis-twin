"""GCP configuration drift detection: compares discovered IAM bindings & SA states against approved baseline."""
from __future__ import annotations

import hashlib
import json

from ..core.lab_model import IDENTITY_IDS, REMEDIABLE_RESOURCES, approved_resource_bindings, approved_sa_bindings, utcnow
from . import incident_service as inc
from .runtime import Runtime


def _drift_log_entry(env, method_name: str, service_name: str, resource_name: str, res_type: str, res_labels: dict, deltas: list[dict], key: str) -> dict:
    digest = hashlib.sha256((method_name + key + json.dumps(deltas, sort_keys=True)).encode()).hexdigest()[:20]
    return {
        "event_id": f"drift-{digest}",
        "insertId": f"drift-{digest}",
        "logName": f"projects/{env.project_id}/logs/cloudaudit.googleapis.com%2Factivity",
        "timestamp": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
        "resource": {"type": res_type, "labels": {"project_id": env.project_id, **res_labels}},
        "protoPayload": {
            "serviceName": service_name,
            "methodName": method_name,
            "resourceName": resource_name,
            "authenticationInfo": {"principalEmail": "unknown-drift-detector@local"},
            "authorizationInfo": [{"resource": resource_name, "permission": "resourcemanager.projects.setIamPolicy", "granted": True}],
            "serviceData": {"policyDelta": {"bindingDeltas": deltas}},
            "status": {"code": 0},
        },
        "_drift": True,
    }


def drift_records(env, lab) -> list[dict]:
    out: list[dict] = []
    managed_members = {lab.member(lid) for lid in ("reports", "analytics", "document-caller", "document")}

    for res_id in sorted(REMEDIABLE_RESOURCES):
        res = env.resource(res_id)
        if res is None or res.iam_policy is None:
            continue
        approved = {(b.role, m) for b in approved_resource_bindings(lab, res_id) for m in b.members if m in managed_members}
        current = {(b.role, m) for b in res.iam_policy.bindings for m in b.members if m in managed_members or m in ("allUsers", "allAuthenticatedUsers")}
        added = sorted(current - approved)
        if added:
            deltas = [{"action": "ADD", "role": r, "member": m} for r, m in added]
            if res.type == "GCS_BUCKET":
                out.append(_drift_log_entry(env, "SetIamPolicy", "storage.googleapis.com", res.resource_name, "gcs_bucket", {"bucket_name": res.name}, deltas, res_id))
            else:
                out.append(_drift_log_entry(env, "SetIamPolicy", "run.googleapis.com", res.resource_name, "cloud_run_revision", {"service_name": res.name}, deltas, res_id))

    for sa_id in sorted(IDENTITY_IDS):
        ident = env.identity(sa_id)
        if ident is None or ident.iam_policy is None:
            continue
        approved = {(b.role, m) for b in approved_sa_bindings(lab, sa_id) for m in b.members if m in managed_members}
        current = {(b.role, m) for b in ident.iam_policy.bindings for m in b.members if m in managed_members}
        added = sorted(current - approved)
        if added:
            deltas = [{"action": "ADD", "role": r, "member": m} for r, m in added]
            out.append(_drift_log_entry(env, "SetIamPolicy", "iam.googleapis.com", ident.resource_name, "service_account", {"email_id": ident.email}, deltas, sa_id))

    return out


def check_drift(rt: Runtime) -> dict:
    env = rt.environment_unlocked()
    records = drift_records(env, rt.lab)
    result = inc.ingest_records(rt, records, "drift") if records else {"stored": 0, "incidents_created": [], "incidents_updated": []}
    rt.monitor["last_drift_check"] = utcnow().isoformat()
    rt.monitor["drift_findings"] = len(records)
    return {
        "drift_findings": len(records),
        **{k: result.get(k) for k in ("stored", "incidents_created", "incidents_updated")},
        "items": [
            {
                "method": r["protoPayload"]["methodName"],
                "target": r["protoPayload"]["resourceName"],
                "deltas": r["protoPayload"]["serviceData"]["policyDelta"]["bindingDeltas"],
            }
            for r in records
        ],
    }
