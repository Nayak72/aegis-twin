"""Legitimate application dependency evaluation."""
from __future__ import annotations

from ..schemas import Environment
from .permissions import ALLOW, UNKNOWN, authorize_all, authorize_any, principal_for

SERVICE_STATUSES = ("operational", "degraded", "unavailable", "stopped", "unknown")


def evaluate_requirement(env: Environment, req) -> dict:
    principal = env.identity(req.principal)
    resource = env.resource(req.resource)
    if principal is None or resource is None:
        return {"id": req.id, "status": "UNKNOWN", "reason": "principal or resource missing from environment"}
    if req.requires_active_credential and not principal.credential_active:
        return {"id": req.id, "status": "FAIL", "reason": f"{principal.name} has no active credential"}
    result = authorize_all(principal_for(principal, env=env), req.action, resource.probe_arns(req.object_prefix),
                           resource.resource_policy, env.account_id, resource.tags)
    if result == ALLOW:
        return {"id": req.id, "status": "PASS", "reason": f"{req.action} allowed on {resource.name}"}
    if result == UNKNOWN:
        return {"id": req.id, "status": "UNKNOWN", "reason": "authorization outcome outside supported model"}
    some, _, _ = authorize_any(principal_for(principal, env=env), req.action, resource.probe_arns(req.object_prefix),
                               resource.resource_policy, f"resource-policy:{resource.id}", env.account_id, resource.tags)
    if some == ALLOW:  # allowed on part of the required objects only
        return {"id": req.id, "status": "FAIL", "partial": True, "reason": f"{req.action} allowed on only part of {resource.name}"}
    return {"id": req.id, "status": "FAIL", "reason": f"{req.action} denied on {resource.name}"}


def operational_status(env: Environment, reqs: list[dict]) -> str:
    """operational | degraded | unavailable | stopped | unknown, derived only from the dependency model."""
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
        out.append({"id": svc.id, "name": svc.name, "criticality": svc.criticality, "status": status,
                    "operational": status == "PASS", "operational_status": operational_status(env, reqs), "reason": reason,
                    "requirements": reqs})
    return out
