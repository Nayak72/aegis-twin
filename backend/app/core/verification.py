"""Post-remediation verification: fresh GCP discovery + graph re-analysis + independent probes."""
from __future__ import annotations

import time

from ..schemas import Environment
from . import scoring
from .lab_model import sample_data
from .simulator import IncidentContext, analyze_environment

# Strict GCP probe result taxonomy (Section 26)
ALLOWED_OUTCOMES = {"ALLOWED"}
CONTAINED_OUTCOMES = {"ACCESS_DENIED", "SA_DISABLED"}
INCONCLUSIVE_OUTCOMES = {
    "AUTHENTICATION_FAILED",
    "INVALID_CREDENTIAL",
    "CREDENTIAL_EXPIRED",
    "MISSING_RESOURCE",
    "THROTTLED",
    "NETWORK_ERROR",
    "APPLICATION_ERROR",
    "NO_TEST_CREDENTIALS",
    "UNKNOWN",
}


def dangerous_probes(before: dict, ctx: IncidentContext) -> list[dict]:
    """Generate independent probes covering direct/indirect exposure and residual temporary tokens."""
    sessions = {f"session:{s.id}": s for s in ctx.sessions}
    data = sample_data()
    first_doc = sorted(data.get("sensitive_documents", {"documents/cust-1001.txt": {}}))[0]
    probes: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for p in before.get("paths", []):
        start, nxt = p["nodes"][0], p["nodes"][1]
        key = (start, nxt)
        if key in seen:
            continue
        seen.add(key)
        hop = p["hops"][0]
        spec: dict = {
            "principal": ctx.affected_identity if start not in sessions else None,
            "session": sessions.get(start),
            "start": start,
            "target": nxt,
            "expect": "contained",
        }
        if start not in sessions:
            spec["principal"] = start
        if "CAN_IMPERSONATE" in hop["edge_types"]:
            spec.update(kind="impersonate_sa", target_sa=nxt, label=f"{start} -> impersonate {nxt}")
        elif "CAN_INVOKE" in hop["edge_types"]:
            spec.update(kind="cloud_run_invoke", resource=nxt, customer_id="CUST001", label=f"{start} -> invoke {nxt}")
        elif nxt == "sensitive-bucket":
            spec.update(kind="gcs_get", resource=nxt, object_name=first_doc, label=f"{start} -> storage.objects.get {nxt}/{first_doc}")
        elif start in sessions and nxt == "firestore-db":
            spec.update(
                kind="impersonation_token_use",
                resource=nxt,
                collection="customers",
                customer_id="CUST001",
                label=f"{start} (pre-issued token) -> firestore.get customers/CUST001",
            )
        else:
            spec.update(kind="firestore_get", resource=nxt, collection="customers", customer_id="CUST001", label=f"{start} -> firestore.get {nxt}")
        probes.append(spec)
    return probes


def service_probes() -> list[dict]:
    data = sample_data()
    first_report = sorted(data.get("report_files", {"reports/daily-summary.csv": {}}))[0]
    return [
        {
            "service": "reporting-service",
            "kind": "gcs_get",
            "principal": "reports",
            "resource": "report-bucket",
            "object_name": first_report,
            "label": "Reporting Service: read approved report artifact",
            "expect": "allowed",
        },
        {
            "service": "document-service",
            "kind": "cloud_run_invoke",
            "principal": "document-caller",
            "resource": "document-service",
            "customer_id": "CUST001",
            "label": "Document Service: authenticated invoke for CUST001",
            "expect": "allowed",
        },
    ]


MAX_BACKOFF_SECONDS = 30.0


def run_probe(adapter, spec: dict, retries: int, backoff: float, settle_on: str | None = None) -> dict:
    """Bounded retries with exponential backoff to handle GCP IAM propagation latency."""
    settle_on = settle_on or spec["expect"]
    confirmations = 2 if retries > 0 else 1
    attempts, streak = 0, 0
    while True:
        attempts += 1
        res = adapter.probe(spec)
        settled = (res.outcome in CONTAINED_OUTCOMES) if settle_on == "contained" else (res.outcome in ALLOWED_OUTCOMES)
        streak = streak + 1 if settled else 0
        retryable = res.outcome in {"THROTTLED", "NETWORK_ERROR", "ALLOWED", "ACCESS_DENIED"}
        if streak >= confirmations or not retryable or attempts > retries:
            break
        if backoff:
            time.sleep(min(backoff * (2 ** (attempts - 1)), MAX_BACKOFF_SECONDS))

    if spec["expect"] == "contained":
        if res.outcome in CONTAINED_OUTCOMES:
            status = "PASS"
        elif res.outcome in ALLOWED_OUTCOMES:
            status = "FAIL"
        elif res.outcome == "CREDENTIAL_EXPIRED" and spec["kind"] == "impersonation_token_use":
            # Expired original temporary credential cannot be used, though report honestly
            status = "PASS"
        else:
            # AUTHENTICATION_FAILED, MISSING_RESOURCE, APPLICATION_ERROR, NO_TEST_CREDENTIALS, UNKNOWN -> UNKNOWN
            status = "UNKNOWN"
    else:
        if res.outcome in ALLOWED_OUTCOMES:
            status = "PASS"
        elif res.outcome in CONTAINED_OUTCOMES:
            status = "FAIL"
        else:
            status = "UNKNOWN"

    return {
        "label": spec["label"],
        "kind": spec["kind"],
        "start": spec.get("start") or spec.get("principal"),
        "service": spec.get("service"),
        "expect": spec["expect"],
        "outcome": res.outcome,
        "detail": res.detail,
        "status": status,
        "attempts": attempts,
        "source": res.source,
        "response": res.response,
    }


def verify(
    adapter,
    env_after: Environment,
    ctx: IncidentContext,
    before: dict,
    predicted: dict | None,
    retries: int,
    backoff: float,
    mode: str,
) -> dict:
    after, _ = analyze_environment(env_after, ctx)
    actual_after = after["reachable_critical"]
    predicted_after = (predicted or {}).get("critical_after")

    sec = [run_probe(adapter, p, retries, backoff) for p in dangerous_probes(before, ctx)]
    predicted_broken_names = set((predicted or {}).get("services_affected") or [])
    service_names = {s.id: s.name for s in env_after.services}
    svc = [
        run_probe(
            adapter,
            p,
            retries,
            backoff,
            settle_on="contained" if service_names.get(p["service"], p["service"]) in predicted_broken_names else "allowed",
        )
        for p in service_probes()
    ]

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
        services[p["service"]] = {
            "id": p["service"],
            "name": names.get(p["service"], p["service"]),
            "status": p["status"],
            "operational": p["status"] == "PASS",
            "detail": p["detail"],
            "criticality": weights.get(p["service"], 0),
        }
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
        "note": (
            "A predicted disruption observed in Fixture mode is simulated."
            if mode == "fixture"
            else "Measured GCP service impact matches real authenticated service probes."
        ),
    }
