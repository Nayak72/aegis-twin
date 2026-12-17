"""Legitimate application service dependency evaluation for GCP."""
from __future__ import annotations

from ..schemas import Environment
from .permissions import ALLOW, UNKNOWN, authorize, authorize_any

SERVICE_STATUSES = ("operational", "degraded", "unavailable", "stopped", "unknown")


def evaluate_requirement(env: Environment, req) -> dict:
    principal = env.identity(req.principal)
    resource = env.resource(req.resource)
    if principal is None or resource is None:
        return {"id": req.id, "status": "UNKNOWN", "reason": "principal or resource missing from environment"}
    if req.requires_active_identity and principal.disabled:
        return {"id": req.id, "status": "FAIL", "reason": f"service account {principal.email} is disabled"}

    if resource.type == "GCS_BUCKET":
        objs = [k for k in resource.objects if not req.object_prefix or k.startswith(req.object_prefix)]
        if not objs:
            result = authorize(env, req.principal, req.permission, req.resource).decision
        else:
            # All matching approved objects must succeed
            decisions = [authorize(env, req.principal, req.permission, req.resource, object_name=o).decision for o in objs]
            if all(d == ALLOW for d in decisions):
                result = ALLOW
            elif any(d == ALLOW for d in decisions) and UNKNOWN not in decisions:
                return {
                    "id": req.id,
                    "status": "FAIL",
                    "partial": True,
                    "reason": f"{req.permission} allowed on only part of {resource.name}",
                }
            elif UNKNOWN in decisions:
                result = UNKNOWN
            else:
                result = "DENY"
    else:
        result = authorize(env, req.principal, req.permission, req.resource).decision

    if result == ALLOW:
        return {"id": req.id, "status": "PASS", "reason": f"{req.permission} allowed on {resource.name}"}
    if result == UNKNOWN:
        return {"id": req.id, "status": "UNKNOWN", "reason": "authorization outcome outside supported model"}
    return {"id": req.id, "status": "FAIL", "reason": f"{req.permission} denied on {resource.name}"}


def operational_status(env: Environment, reqs: list[dict]) -> str:
    """operational | degraded | unavailable | stopped | unknown derived from the dependency model."""
    if not env.services_running:
        return "stopped"
    failed = [r for r in reqs if r["status"] == "FAIL"]
    if failed:
        return "degraded" if all(r.get("partial") for r in failed) else "unavailable"
    if any(r["status"] == "UNKNOWN" for r in reqs):
        return "unknown"
    return "operational"


def evaluate_services(env: Environment) -> list[dict]:
    out = []
    for svc in env.services:
        reqs = [evaluate_requirement(env, r) for r in svc.requirements]
        if not env.services_running:
            status, reason = "FAIL", "application clients stopped"
        elif any(r["status"] == "FAIL" for r in reqs):
            status, reason = "FAIL", "; ".join(r["reason"] for r in reqs if r["status"] == "FAIL")
        elif any(r["status"] == "UNKNOWN" for r in reqs):
            status, reason = "UNKNOWN", "one or more requirements could not be evaluated"
        else:
            status, reason = "PASS", "all requirements satisfied"
        out.append(
            {
                "id": svc.id,
                "name": svc.name,
                "criticality": svc.criticality,
                "status": status,
                "operational": status == "PASS",
                "operational_status": operational_status(env, reqs),
                "reason": reason,
                "requirements": reqs,
            }
        )
    return out
