"""Observed legitimate usage: a data-driven complement to the manual dependency model.

Distinct successful operations seen in the event history (excluding incident evidence) are re-authorized against a
strategy's predicted environment. Calls that succeeded before but would be denied afterwards are reported as observed
usage the strategy would break - including usage the hand-written dependency file does not declare.
"""
from __future__ import annotations

from ..schemas import Environment
from .lab_model import LabMap
from .permissions import ALLOW, DENY, IMPLICIT_DENY, authorize, principal_for

EVENT_ACTIONS = {
    ("s3.amazonaws.com", "GetObject"): "s3:GetObject",
    ("dynamodb.amazonaws.com", "GetItem"): "dynamodb:GetItem",
    ("dynamodb.amazonaws.com", "Query"): "dynamodb:Query",
    ("dynamodb.amazonaws.com", "Scan"): "dynamodb:Scan",
    ("lambda.amazonaws.com", "Invoke"): "lambda:InvokeFunction",
}


def usage_from_events(events: list[dict], lab: LabMap, exclude_event_ids: set[str]) -> list[dict]:
    """Distinct (principal, action, resource ARN) triples from successful, non-incident events by lab identities.

    Role-session activity is attributed to the role (only the role's own policies can be re-evaluated).
    """
    seen: dict[tuple, dict] = {}
    for ev in events:
        if ev.get("outcome") != "success" or ev["event_id"] in exclude_event_ids:
            continue
        action = EVENT_ACTIONS.get((ev.get("event_source"), ev.get("event_name")))
        principal = ev.get("actor_identity")
        targets = ev.get("target_resources") or []
        if not action or principal not in lab.names or not targets or targets[0] not in lab.names:
            continue
        if ev.get("actor_type") == "AssumedRole" and principal != "lab-lambda-role":
            continue  # third-party sessions of a role are not legitimate baseline usage
        resource = targets[0]
        arn = f"{lab.arn(resource)}/{ev['object_key']}" if action == "s3:GetObject" and ev.get("object_key") else lab.arn(resource)
        key = (principal, action, arn)
        entry = seen.setdefault(key, {"principal": principal, "action": action, "resource": resource, "arn": arn, "count": 0,
                                      "last_seen": ev["event_time"]})
        entry["count"] += 1
        entry["last_seen"] = max(entry["last_seen"], ev["event_time"])
    return sorted(seen.values(), key=lambda u: (u["principal"], u["action"], u["arn"]))


def _allowed(env: Environment, u: dict) -> str:
    ident = env.identity(u["principal"])
    res = env.resource(u["resource"])
    if ident is None or res is None:
        return "UNKNOWN"
    if ident.type == "IAM_USER" and not ident.credential_active:
        return DENY
    return authorize(principal_for(ident, env=env), u["action"], u["arn"], res.resource_policy, account_id=env.account_id,
                     resource_tags=res.tags).result


def usage_impact(before: Environment, after: Environment, usage: list[dict]) -> dict:
    broken, preserved, unknown = [], 0, 0
    for u in usage:
        b, a = _allowed(before, u), _allowed(after, u)
        if b == ALLOW and a in (DENY, IMPLICIT_DENY):
            broken.append(u)
        elif b == ALLOW and a == ALLOW:
            preserved += 1
        elif b == ALLOW:
            unknown += 1
    return {"observed_operations": len(usage), "broken": broken, "preserved": preserved, "unknown": unknown}
