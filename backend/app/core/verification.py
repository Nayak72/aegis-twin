"""Post-remediation verification: fresh discovery + graph re-analysis + controlled probes.

It never reads the simulation result as the outcome; predicted values are used
only for the comparison.
"""
from __future__ import annotations

import time

from ..schemas import Environment
from . import scoring
from .lab_model import sample_data
from .simulator import IncidentContext, analyze_environment

CONTAINED = {"ACCESS_DENIED", "INVALID_CREDENTIAL", "SESSION_EXPIRED"}
INCONCLUSIVE = {"NETWORK_ERROR", "THROTTLED", "MISSING_RESOURCE", "NO_TEST_CREDENTIALS", "INDETERMINATE", "UNEXPECTED_ERROR"}


def dangerous_probes(before: dict, ctx: IncidentContext) -> list[dict]:
    """One probe per first hop of the pre-remediation critical attack paths."""
    sessions = {f"session:{s.id}": s for s in ctx.sessions}
    data = sample_data()
    probes, seen = [], set()
    for p in before.get("paths", []):
        start, nxt = p["nodes"][0], p["nodes"][1]
        key = (start, nxt)
        if key in seen:
            continue
        seen.add(key)
        hop = p["hops"][0]
        spec = {"principal": ctx.affected_identity if start not in sessions else None, "session": sessions.get(start),
                "start": start, "target": nxt, "expect": "contained"}
        if start not in sessions:
            spec["principal"] = start
        if "CAN_ASSUME" in hop["edge_types"]:
            spec.update(kind="assume_role", role=nxt, label=f"{start} -> AssumeRole {nxt}")
        elif "CAN_INVOKE" in hop["edge_types"]:
            spec.update(kind="invoke", customer_id="CUST001", label=f"{start} -> Invoke {nxt}")
        elif nxt == "aegis-sensitive-data":
            spec.update(kind="s3_get", resource=nxt, key=sorted(data["sensitive_documents"])[0], label=f"{start} -> GetObject {nxt}")
        else:
            spec.update(kind="ddb_get", resource=nxt, customer_id="CUST001", label=f"{start} -> GetItem {nxt}")
        probes.append(spec)
    return probes


def service_probes() -> list[dict]:
    data = sample_data()
    return [
        {"service": "reporting-service", "kind": "s3_get", "principal": "lab-reports-user", "resource": "aegis-report-assets",
         "key": sorted(data["report_files"])[0], "label": "Reporting Service: read report file", "expect": "allowed"},
        {"service": "document-service", "kind": "invoke", "principal": "lab-document-user", "customer_id": "CUST001",
         "label": "Document Service: invoke Lambda for CUST001", "expect": "allowed"},
    ]


MAX_BACKOFF_SECONDS = 30.0  # cap each wait so ~10 retries cover several minutes of IAM propagation


def run_probe(adapter, spec: dict, retries: int, backoff: float, settle_on: str | None = None) -> dict:
    """Bounded retries (IAM propagation). Never mutates configuration to force a result.

    settle_on ("contained" | "allowed", default: the probe's own expectation) is the state the change is expected to
    produce; retries only WAIT for it, and the reported outcome is always the last one observed. While IAM changes
    propagate, AWS endpoints can disagree (a live run saw DENIED -> ALLOWED -> DENIED), so with retries available the
    settled state must be observed on two consecutive attempts before it is accepted - a single stale answer from an
    endpoint the change has not reached yet must not hide a real outage or a real containment.
    """
    settle_on = settle_on or spec["expect"]
    confirmations = 2 if retries > 0 else 1
    attempts, streak = 0, 0
    while True:
        attempts += 1
        res = adapter.probe(spec)
        settled = (res.outcome in CONTAINED) if settle_on == "contained" else (res.outcome == "ALLOWED")
        streak = streak + 1 if settled else 0
        retryable = res.outcome in {"THROTTLED", "NETWORK_ERROR", "ALLOWED", "ACCESS_DENIED"}
        if streak >= confirmations or not retryable or attempts > retries:
            break
        if backoff:
            time.sleep(min(backoff * (2 ** (attempts - 1)), MAX_BACKOFF_SECONDS))
    if spec["expect"] == "contained":
        # A Lambda function error means the invocation reached the function: it is not evidence that invocation
        # permission was blocked. For any other unexpected function error, preserve uncertainty rather than pass.
        status = "PASS" if res.outcome in CONTAINED else (
            "FAIL" if res.outcome == "ALLOWED" or (res.outcome == "FUNCTION_ERROR" and spec["kind"] == "invoke") else "UNKNOWN")
    else:
        status = "PASS" if res.outcome == "ALLOWED" else ("UNKNOWN" if res.outcome in INCONCLUSIVE else "FAIL")
    return {"label": spec["label"], "kind": spec["kind"], "start": spec.get("start") or spec.get("principal"),
            "service": spec.get("service"), "expect": spec["expect"], "outcome": res.outcome, "detail": res.detail,
            "status": status, "attempts": attempts, "source": res.source, "response": res.response}


def verify(adapter, env_after: Environment, ctx: IncidentContext, before: dict, predicted: dict | None,
           retries: int, backoff: float, mode: str) -> dict:
    # 1. graph verification from FRESH discovery
    after, _ = analyze_environment(env_after, ctx)
    actual_after = after["reachable_critical"]
    predicted_after = (predicted or {}).get("critical_after")

    # 2. security probes with controlled identities
    sec = [run_probe(adapter, p, retries, backoff) for p in dangerous_probes(before, ctx)]
    # 3. legitimate service probes with the intended identities. A service the simulation predicts the change will
    # break is given time for the change to propagate (settle on "contained") before it is judged; one that should
    # keep working settles on "allowed". Either way the last observed outcome is what is reported.
    predicted_broken_names = set((predicted or {}).get("services_affected") or [])
    service_names = {s.id: s.name for s in env_after.services}
    svc = [run_probe(adapter, p, retries, backoff,
                     settle_on="contained" if service_names.get(p["service"], p["service"]) in predicted_broken_names else "allowed")
           for p in service_probes()]

    if any(p["status"] == "FAIL" for p in sec) or actual_after:
        security_status = "FAIL"
    elif any(p["status"] == "UNKNOWN" for p in sec) or after["unknown_critical"]:
        security_status = "UNKNOWN"
    elif not sec and not before.get("reachable_critical"):
        security_status = "NOT_APPLICABLE"
    else:
        security_status = "PASS"

    weights = {s.id: s.criticality for s in env_after.services}
    names = {s.id: s.name for s in env_after.services}
    services = {}
    for p in svc:
        services[p["service"]] = {"id": p["service"], "name": names.get(p["service"], p["service"]), "status": p["status"],
                                  "operational": p["status"] == "PASS", "detail": p["detail"], "criticality": weights.get(p["service"], 0)}
    unknown_service = any(s["status"] == "UNKNOWN" for s in services.values())
    actual_disruption = None if unknown_service else scoring.disruption(list(services.values()))
    predicted_disruption = (predicted or {}).get("disruption")
    predicted_broken = set((predicted or {}).get("services_affected") or [])
    actual_broken = {s["name"] for s in services.values() if s["status"] == "FAIL"}

    if predicted is None or unknown_service or security_status == "UNKNOWN":
        matched = "UNKNOWN"
    else:
        matched = "PASS" if (sorted(actual_after) == sorted(predicted_after or []) and predicted_broken == actual_broken) else "FAIL"
    availability = "UNKNOWN" if unknown_service else ("PASS" if not actual_broken else "FAIL")
    known = [p for p in sec + svc if p["status"] != "UNKNOWN"]
    if mode == "fixture":
        confidence = "Simulated (fixture permission-engine probes)"
    else:
        confidence = "High" if len(known) == len(sec + svc) else ("Low" if not known else "Medium")

    return {
        "security_objective": security_status,
        "critical_assets_still_reachable": actual_after,
        "unknown_critical": after["unknown_critical"],
        "predicted_critical_after": predicted_after,
        "document_service": services.get("document-service", {}).get("status", "UNKNOWN"),
        "reporting_service": services.get("reporting-service", {}).get("status", "UNKNOWN"),
        "services": list(services.values()),
        "availability_status": availability,
        "predicted_disruption": predicted_disruption,
        "actual_disruption": actual_disruption,
        "prediction_matched": matched,
        "verification_confidence": confidence,
        "security_checks": sec,
        "service_checks": svc,
        "graph_after": after,
        "mode": mode,
        "note": ("A predicted outage observed in the fixture is simulated." if mode == "fixture" else
                 "A predicted outage that occurs is consistent with the simulation but is still a real outage."),
    }
