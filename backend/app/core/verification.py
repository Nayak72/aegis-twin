"""Post-remediation verification: fresh Firebase discovery + graph re-analysis + independent user-token probes."""
from __future__ import annotations

import time
from functools import partial

from ..schemas import Environment
from . import scoring
from .lab_model import sample_data
from .parallel import independent_checks
from .simulator import IncidentContext, analyze_environment

ALLOWED_OUTCOMES = {"ALLOWED"}
CONTAINED_OUTCOMES = {"ACCESS_DENIED", "USER_DISABLED", "SESSION_RESTRICTED", "SA_DISABLED"}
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
    """Generate independent user-token probes covering direct, workload-mediated, and stale-token exposure."""
    sessions = {f"session:{s.id}": s for s in ctx.sessions}
    data = sample_data()
    sens_raw = data.get("sensitive_documents") or {}
    if isinstance(sens_raw, dict) and sens_raw:
        first_sens = sorted(sens_raw.keys())[0]
    elif isinstance(sens_raw, list) and sens_raw:
        first_sens = sens_raw[0].get("id") or sens_raw[0].get("doc_id") or "customer001.json"
    else:
        first_sens = "customer001.json"
    probes: list[dict] = []
    seen: set[tuple[str, str]] = set()

    for p in before.get("paths", []):
        nodes = p.get("nodes") or []
        if len(nodes) < 2:
            continue
        # Handle both [user -> target] and [user -> session -> target]
        start, nxt = nodes[0], nodes[1]
        if nxt in sessions and len(nodes) >= 3:
            start, nxt = nxt, nodes[2]
        key = (start, nxt)
        if key in seen:
            continue
        seen.add(key)

        hop_types: set[str] = set()
        for h in p.get("hops", []):
            if h.get("from") == start and h.get("to") == nxt:
                hop_types.update(h.get("edge_types", []))

        spec: dict = {
            "principal": ctx.affected_identity if start not in sessions else sessions[start].identity_id,
            "session": sessions.get(start),
            "start": start,
            "target": nxt,
            "expect": "contained",
        }
        if start not in sessions:
            spec["principal"] = start

        if "CAN_INVOKE" in hop_types or nxt == "document-service":
            spec.update(
                kind="document_service_invoke",
                resource="document-service",
                customer_id="CUST001",
                label=f"{start} -> invoke Local Document Service (/process CUST001)",
            )
        elif start in sessions:
            col = "customer_records" if nxt == "customer-records" else "sensitive_documents"
            doc_id = "CUST001" if col == "customer_records" else first_sens
            spec.update(
                kind="retained_token_use",
                resource=nxt,
                collection=col,
                document_id=doc_id,
                label=f"{start} (retained ID token) -> firestore.get {col}/{doc_id}",
            )
        elif nxt == "sensitive-documents":
            spec.update(
                kind="firestore_get",
                resource=nxt,
                collection="sensitive_documents",
                document_id=first_sens,
                label=f"{start} -> firestore.get sensitive_documents/{first_sens}",
            )
        elif nxt == "customer-records":
            spec.update(
                kind="firestore_get",
                resource=nxt,
                collection="customer_records",
                document_id="CUST001",
                label=f"{start} -> firestore.get customer_records/CUST001",
            )
        else:
            spec.update(
                kind="firestore_get",
                resource=nxt,
                collection="sensitive_documents",
                document_id=first_sens,
                label=f"{start} -> firestore.get {nxt}/{first_sens}",
            )
        probes.append(spec)
    return probes


def service_probes() -> list[dict]:
    data = sample_data()
    rep_raw = data.get("reporting_assets") or data.get("report_files") or {}
    if isinstance(rep_raw, dict) and rep_raw:
        first_report = sorted(rep_raw.keys())[0]
    elif isinstance(rep_raw, list) and rep_raw:
        first_report = rep_raw[0].get("id") or rep_raw[0].get("doc_id") or "report-2026-01.csv"
    else:
        first_report = "report-2026-01.csv"
    return [
        {
            "service": "reporting-service",
            "kind": "firestore_get",
            "principal": "reports",
            "resource": "reporting-assets",
            "collection": "reporting_assets",
            "document_id": first_report,
            "label": f"Reporting Service: read reporting_assets/{first_report} (20% weight)",
            "expect": "allowed",
        },
        {
            "service": "document-service",
            "kind": "document_service_invoke",
            "principal": "document-caller",
            "resource": "document-service",
            "customer_id": "CUST001",
            "label": "Document Service: authenticated invoke for CUST001 (80% weight)",
            "expect": "allowed",
        },
    ]


MAX_BACKOFF_SECONDS = 20.0
MAX_CONFIRMATION_DELAY_SECONDS = 0.25


def run_probe(adapter, spec: dict, retries: int, backoff: float, settle_on: str | None = None) -> dict:
    """Bounded retries with exponential backoff to handle Firestore entitlement propagation."""
    settle_on = settle_on or spec["expect"]
    confirmations = 2 if retries > 0 else 1
    attempts, streak = 0, 0
    while True:
        attempts += 1
        res = adapter.probe(spec)
        settled = (res.outcome in CONTAINED_OUTCOMES) if settle_on == "contained" else (res.outcome in ALLOWED_OUTCOMES)
        streak = streak + 1 if settled else 0
        retryable = res.outcome in {"THROTTLED", "NETWORK_ERROR", "ALLOWED", "ACCESS_DENIED"} and res.source != "spark-quota-guard"
        if streak >= confirmations or not retryable or attempts > retries:
            break
        if backoff:
            # A second fresh observation is still required. Only failures
            # need the full propagation / rate-limit backoff.
            delay = min(backoff * (2 ** (attempts - 1)), MAX_BACKOFF_SECONDS)
            if settled and getattr(adapter, "mode", None) == "firebase":
                delay = min(delay, MAX_CONFIRMATION_DELAY_SECONDS)
            time.sleep(delay)

    if spec["expect"] == "contained":
        if res.outcome in CONTAINED_OUTCOMES:
            status = "PASS"
        elif res.outcome in ALLOWED_OUTCOMES:
            status = "FAIL"
        else:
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


def run_probe_group(adapter, jobs: list[tuple[dict, str | None]], retries: int, backoff: float) -> list[dict]:
    """Overlap independent checks, preserving the order and retry state of each."""
    tasks = [partial(run_probe, adapter, spec, retries, backoff, settle_on=goal) for spec, goal in jobs]
    if getattr(adapter, "mode", None) == "firebase" and len(tasks) > 1:
        return independent_checks(tasks)
    return [task() for task in tasks]


def verify(
    adapter,
    env_after: Environment,
    ctx: IncidentContext,
    before: dict,
    predicted: dict | None,
    retries: int,
    backoff: float,
    mode: str,
    *, security_specs: list[dict] | None = None, service_specs: list[dict] | None = None,
) -> dict:
    after, _ = analyze_environment(env_after, ctx)
    actual_after = after["reachable_critical"]
    predicted_after = (predicted or {}).get("critical_after")

    security = security_specs if security_specs is not None else dangerous_probes(before, ctx)
    services_to_check = service_specs if service_specs is not None else service_probes()
    predicted_broken_names = set((predicted or {}).get("services_affected") or [])
    service_names = {s.id: s.name for s in env_after.services}
    jobs = [(p, None) for p in security]
    jobs.extend(
        (p, "contained" if service_names.get(p["service"]) in predicted_broken_names else "allowed")
        for p in services_to_check
    )
    results = run_probe_group(adapter, jobs, retries, backoff)
    sec, svc = results[:len(security)], results[len(security):]

    sec_fail = any(x["status"] == "FAIL" for x in sec) or bool(actual_after)
    sec_unknown = any(x["status"] == "UNKNOWN" for x in sec) or bool(after["unknown_critical"]) or (not env_after.discovery_complete)
    sec_obj = "FAIL" if sec_fail else ("UNKNOWN" if sec_unknown else "PASS")

    svc_by_id = {x["service"]: x for x in svc}
    all_weights = sum(s.criticality for s in env_after.services) or 1
    broken_weight = sum(s.criticality for s in env_after.services if svc_by_id.get(s.id, {}).get("status") != "PASS")
    actual_disruption = round(broken_weight / all_weights, 4)

    if any(x["status"] == "UNKNOWN" for x in svc):
        svc_obj = "UNKNOWN"
    elif broken_weight:
        svc_obj = "DISRUPTED"
    else:
        svc_obj = "PASS"

    services = {
        s["service"]: {
            "status": "OPERATIONAL" if s["status"] == "PASS" else ("UNKNOWN" if s["status"] == "UNKNOWN" else "DISRUPTED"),
            "probe_status": s["status"],
            "outcome": s["outcome"],
            "detail": s["detail"],
        }
        for s in svc
    }

    return {
        "mode": mode,
        "security_objective": sec_obj,
        "security_status": sec_obj,
        "service_objective": svc_obj,
        "availability_status": svc_obj,
        "overall": "PASS" if (sec_obj == "PASS" and svc_obj == "PASS") else ("FAIL" if sec_obj == "FAIL" else sec_obj),
        "critical_assets_still_reachable": actual_after,
        "unknown_critical_assets": after["unknown_critical"],
        "predicted_critical_assets": predicted_after,
        "prediction_matched": predicted_after is None or set(actual_after) == set(predicted_after),
        "security_probes": sec,
        "service_probes": svc,
        "services": services,
        "document_service": services.get("document-service", {}).get("status", "UNKNOWN"),
        "reporting_service": services.get("reporting-service", {}).get("status", "UNKNOWN"),
        "actual_disruption": actual_disruption,
        "predicted_disruption": (predicted or {}).get("disruption"),
        "uncertainty": scoring.disruption([], []),
        "discovery_complete": env_after.discovery_complete,
        "authorization_uncertainty": env_after.authorization_uncertainty(),
        "after_analysis": after,
    }
