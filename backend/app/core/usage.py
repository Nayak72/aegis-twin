"""Observed legitimate GCP usage: data-driven complement to the dependency model."""
from __future__ import annotations

from ..schemas import Environment
from .lab_model import LabMap
from .permissions import ALLOW, DENY, authorize

EVENT_PERMISSIONS = {
    ("storage.googleapis.com", "storage.objects.get"): "storage.objects.get",
    ("storage.googleapis.com", "storage.objects.list"): "storage.objects.list",
    ("firestore.googleapis.com", "google.firestore.v1.Firestore.GetDocument"): "datastore.entities.get",
    ("firestore.googleapis.com", "datastore.entities.get"): "datastore.entities.get",
    ("run.googleapis.com", "run.routes.invoke"): "run.routes.invoke",
    ("document_service", "document_service.process"): "run.routes.invoke",
}


def usage_from_events(events: list[dict], lab: LabMap, exclude_event_ids: set[str]) -> list[dict]:
    """Distinct (principal, permission, resource) triples from successful non-incident GCP events."""
    seen: dict[tuple, dict] = {}
    for ev in events:
        if ev.get("outcome") != "success" or ev["event_id"] in exclude_event_ids:
            continue
        perm = EVENT_PERMISSIONS.get((ev.get("service_name") or ev.get("event_source"), ev.get("operation") or ev.get("event_name")))
        principal = ev.get("actor_identity")
        targets = ev.get("target_resources") or []
        if not perm or not principal or not targets or targets[0] not in lab.names:
            continue
        if ev.get("delegation_context") and principal != "document":
            continue
        resource = targets[0]
        obj = ev.get("object_key")
        res_ref = f"gs://{lab.names[resource]}/{obj}" if (perm == "storage.objects.get" and obj) else lab.full_resource_name(resource)
        key = (principal, perm, resource, obj or "")
        entry = seen.setdefault(
            key,
            {
                "principal": principal,
                "permission": perm,
                "resource": resource,
                "object_name": obj,
                "resource_name": res_ref,
                "count": 0,
                "last_seen": ev["event_time"],
            },
        )
        entry["count"] += 1
        entry["last_seen"] = max(entry["last_seen"], ev["event_time"])
    return sorted(seen.values(), key=lambda u: (u["principal"], u["permission"], u["resource_name"]))


def _allowed(env: Environment, u: dict) -> str:
    ident = env.identity(u["principal"])
    res = env.resource(u["resource"])
    if ident is None or res is None:
        return "UNKNOWN"
    return authorize(env, ident.id, u["permission"], res.id, object_name=u.get("object_name")).decision


def usage_impact(before: Environment, after: Environment, usage: list[dict]) -> dict:
    broken, preserved, unknown = [], 0, 0
    for u in usage:
        b, a = _allowed(before, u), _allowed(after, u)
        if b == ALLOW and a == DENY:
            broken.append(u)
        elif b == ALLOW and a == ALLOW:
            preserved += 1
        elif b == ALLOW:
            unknown += 1
    return {"observed_operations": len(usage), "broken": broken, "preserved": preserved, "unknown": unknown}
