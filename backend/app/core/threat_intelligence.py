"""Firebase Spark threat intelligence normalization, R01-R06 correlation, and session extraction."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import re
from typing import Any

from ..schemas import AuthSession
from .lab_model import IDENTITY_IDS, LabMap, approved_identities_baseline, knowledge, principal_email

SERVICE_SHORT = {
    "identitytoolkit.googleapis.com": "Firebase Auth",
    "firestore.googleapis.com": "Cloud Firestore",
    "firebaserules.googleapis.com": "Security Rules",
    "document_service": "Document Service (Local)",
    "aegistwin.entitlements": "Lab Entitlements",
}

SENSITIVE_FIELDS = ("authorization", "id_token", "access_token", "refresh_token", "password", "secret", "private_key")


def parse_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def credential_ref(identifier: str | None) -> str | None:
    if not identifier:
        return None
    digest = hashlib.sha256(identifier.encode()).hexdigest()[:12]
    return f"cred:{digest}"


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("***REDACTED***" if any(s in k.lower() for s in SENSITIVE_FIELDS) else _redact(v))
            for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    if isinstance(obj, str) and obj.startswith("eyJ") and len(obj) > 40:
        return "***REDACTED_JWT***"
    return obj


def _canonical_event_id(record: dict, service_name: str, operation: str, ts_iso: str, resource_name: str) -> str:
    if record.get("event_id"):
        return str(record["event_id"])
    raw = f"{service_name}|{operation}|{ts_iso}|{resource_name}|{record.get('correlation_id') or ''}|{record.get('document_id') or ''}"
    return "ev-" + hashlib.sha256(raw.encode()).hexdigest()[:20]


def normalize(record: dict, lab: LabMap, received: datetime, data_source: str) -> dict:
    """Normalize a Firebase cloud request outcome, local Document Service event, or admin operation record.

    Preserves exact provenance in `evidence_source` and never fabricates Google Cloud Audit Logs.
    """
    service_name = str(record.get("service_name") or record.get("event_source") or "firestore.googleapis.com")
    operation = str(record.get("operation") or record.get("method_name") or record.get("event_name") or "")
    method_name = str(record.get("method_name") or operation)

    actor_uid = record.get("uid") or record.get("actor_uid") or ""
    actor_email = record.get("actor_email") or record.get("principal_email") or ""
    actor_identity = (
        record.get("actor_identity")
        or lab.identity_id_for_uid(actor_uid)
        or lab.identity_id_for_email(actor_email)
        or (actor_email or None)
    )
    if actor_identity in lab.identities and not actor_email:
        actor_email = lab.identity_email(actor_identity)
    if actor_identity in lab.identities and not actor_uid:
        actor_uid = lab.identity_uid(actor_identity)

    project_id = record.get("project_id") or lab.project_id
    targets: list[str] = list(record.get("target_resources") or [])
    res_name = str(record.get("resource_name") or record.get("resource") or "")
    collection = str(record.get("collection") or "")
    document_id = record.get("document_id") or record.get("object_key")

    if not targets:
        if service_name == "document_service":
            targets.append("document-service")
        elif collection:
            lid = lab.resource_id_for_name(collection) or collection
            targets.append(lid)
        elif res_name:
            lid = lab.resource_id_for_name(res_name) or lab.identity_id_for_principal(res_name) or res_name
            targets.append(lid)

    target_identity = record.get("target_identity")
    if not target_identity and targets and targets[0] in IDENTITY_IDS:
        target_identity = targets[0]

    http_status = record.get("http_status")
    firebase_error = record.get("firebase_error_code") or ""
    explicit_outcome = record.get("outcome")
    if explicit_outcome in ("success", "denied", "failure"):
        outcome = explicit_outcome
    elif http_status in (401, 403) or "PERMISSION_DENIED" in str(firebase_error).upper():
        outcome = "denied"
    elif http_status is not None and int(http_status) >= 400:
        outcome = "failure"
    else:
        outcome = "success"

    ts_raw = record.get("request_timestamp") or record.get("timestamp") or record.get("event_time") or received.isoformat()
    event_time = parse_time(ts_raw)
    resp_ts = record.get("response_timestamp") or ts_raw
    event_id = _canonical_event_id(record, service_name, operation, event_time.isoformat(), res_name or collection)

    evidence_source = str(
        record.get("evidence_source")
        or (
            "fixture_simulation"
            if data_source == "fixture"
            else ("local_document_service" if service_name == "document_service" else "firebase_cloud_response")
        )
    )

    return {
        "event_id": event_id,
        "workflow_id": record.get("workflow_id"),
        "run_id": record.get("run_id"),
        "scenario_id": record.get("scenario_id"),
        "environment_id": record.get("environment_id") or lab.environment_id,
        "request_id": record.get("correlation_id") or event_id,
        "correlation_id": record.get("correlation_id"),
        "event_time": event_time.isoformat(),
        "request_timestamp": event_time.isoformat(),
        "response_timestamp": parse_time(resp_ts).isoformat(),
        "received_time": received.isoformat(),
        "delay_seconds": round((received - event_time).total_seconds(), 1),
        "provider": "firebase",
        "event_source": service_name,
        "service_name": service_name,
        "service": SERVICE_SHORT.get(service_name, service_name or "Firebase"),
        "event_name": operation,
        "operation": operation,
        "method_name": method_name,
        "actor_identity": actor_identity,
        "actor_uid": actor_uid,
        "actor_email": actor_email or None,
        "actor_name": principal_email(actor_email) or actor_identity,
        "actor_is_operator": bool(record.get("actor_is_operator") or actor_identity == "controller"),
        "read_only": operation in ("firestore.documents.discovery", "firebase.auth.getUser", "firestore.rules.get"),
        "delegation_context": record.get("delegation_context"),
        "credential_ref": record.get("credential_ref") or record.get("_used_token_ref"),
        "issued_credential_ref": record.get("issued_credential_ref") or record.get("_token_ref"),
        "token_expires_at": record.get("token_expires_at"),
        "session_metadata": dict(record.get("session_metadata") or {}),
        "claims_snapshot": dict(record.get("claims_snapshot") or {}),
        "auth_time": record.get("auth_time"),
        "authorization_revision": record.get("authorization_revision"),
        "target_identity": target_identity,
        "target_resources": targets,
        "collection": collection,
        "document_id": document_id,
        "object_key": document_id,
        "resource_name": res_name or collection,
        "entitlement_delta": record.get("entitlement_delta") or {},
        "claims_delta": record.get("claims_delta") or {},
        "http_status": http_status,
        "firebase_error_code": firebase_error or None,
        "source_ip": record.get("source_ip") or "127.0.0.1",
        "user_agent": record.get("user_agent") or "",
        "project_id": project_id,
        "outcome": outcome,
        "data_source": data_source,
        "evidence_source": evidence_source,
        "raw_event_reference": f"{evidence_source}:{event_id}",
        "exercise": record.get("_aegis_exercise") or record.get("exercise"),
        "attributed_exercise": record.get("attributed_exercise"),
        "raw": _redact(dict(record)),
    }


def in_scope(ev: dict, lab: LabMap) -> bool:
    if ev.get("project_id") and ev["project_id"] != lab.project_id:
        return False
    valid_ids = set(IDENTITY_IDS) | set(lab.resources)
    return bool(
        ev.get("actor_identity") in valid_ids
        or set(ev.get("target_resources") or []) & valid_ids
        or ev.get("actor_is_operator")
    )


class DetectionContext:
    def __init__(
        self,
        lab: LabMap,
        rules: dict | None = None,
        expected: dict | None = None,
        mitre: dict | None = None,
        ioc: dict | None = None,
        expected_cidrs: list[str] | None = None,
        *,
        known_operations: list[dict] | None = None,
        operations: list[dict] | None = None,
        boundaries: list[tuple[str, str]] | None = None,
        source_cidrs_override: list[str] | None = None,
        burst_seconds: int = 60,
        unexpected_threshold: int = 10,
        denied_threshold: int = 5,
        merge_seconds: int = 900,
    ) -> None:
        self.lab = lab
        self.rules = rules if rules is not None else knowledge("threat_rules.json")
        self.expected = expected if expected is not None else knowledge("expected_behavior.json")
        self.mitre = mitre if mitre is not None else knowledge("mitre_mapping.json")
        self.ioc = ioc if ioc is not None else knowledge("ioc.json")
        self.expected_cidrs = list(source_cidrs_override if source_cidrs_override is not None else (expected_cidrs or []))
        self.known_operations = list(known_operations if known_operations is not None else (operations or []))
        self.boundaries = list(boundaries or [])
        self.burst_seconds = burst_seconds
        self.unexpected_threshold = unexpected_threshold
        self.denied_threshold = denied_threshold
        self.merge_seconds = merge_seconds


def _recorded(ev: dict) -> bool:
    return ev.get("read_only") is not True


def _match_operation(ev: dict, ctx: DetectionContext) -> dict | None:
    if ev.get("correlation_id"):
        for op in ctx.known_operations:
            if op.get("correlation_id") != ev["correlation_id"]:
                continue
            when = parse_time(ev["event_time"])
            if not (parse_time(op["window_start"]) <= when <= parse_time(op["window_end"])):
                continue
            for match in op.get("match") or []:
                if (match.get("actor_identity") == ev.get("actor_identity")
                        and match.get("event_name") == ev.get("event_name")
                        and (not match.get("target_resources") or set(match["target_resources"]) & set(ev.get("target_resources") or []))
                        and (not match.get("object_key") or match["object_key"] == ev.get("document_id"))):
                    return op
    return None


def _expected(ev: dict, profile_id: str | None, ctx: DetectionContext) -> bool:
    if ev.get("delegation_context"):
        return False
    if ev.get("credential_ref") and (ev.get("claims_snapshot") or {}).get("elevated_role") is not None:
        return False
    prof = ctx.expected["identities"].get(profile_id or "", {})
    if not prof:
        return False
    svc = ev.get("service_name") or ""
    op = ev.get("operation") or ""
    targets = set(ev.get("target_resources") or [])
    for rule in prof.get("expected_operations", []):
        svc_ok = rule["service_name"] in ("*", svc)
        op_ok = "*" in rule["operations"] or op in rule["operations"]
        res_ok = "*" in rule["resources"] or bool(targets & set(rule["resources"]))
        if svc_ok and op_ok and res_ok:
            return True
    return False


def _ip(value: str | None):
    if not value:
        return None
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _ioc_match(ev: dict, ctx: DetectionContext) -> dict | None:
    ip = _ip(ev.get("source_ip"))
    ua = (ev.get("user_agent") or "").lower()
    for ind in ctx.ioc.get("indicators", []):
        if ind["type"] == "ipv4-cidr" and ip and ip in ipaddress.ip_network(ind["value"]):
            return ind
        if ind["type"] == "user-agent-substring" and ind["value"].lower() in ua:
            return ind
    return None


def _config_deviation(ev: dict, lab: LabMap) -> tuple[bool, list[str], list[str]]:
    """Inspect entitlement, claim, or Security Rules change deltas against approved Firebase Spark baseline."""
    approved = approved_identities_baseline(lab)
    target = ev.get("target_identity") or (ev.get("target_resources") or [None])[0]
    ent_delta = ev.get("entitlement_delta") or {}
    claims_delta = ev.get("claims_delta") or {}

    if not target or target not in approved:
        return False, [], []
    base = approved[target]

    extra_cols = [c for c in (ent_delta.get("allowed_collections") or []) if c not in base["allowed_collections"]]
    extra_doc_svc = bool(ent_delta.get("document_service_invoke")) and not base["document_service_invoke"]
    extra_claims = [
        k for k, v in claims_delta.items()
        if k not in base["custom_claims"] or base["custom_claims"].get(k) != v
    ]
    if extra_cols or extra_doc_svc or extra_claims:
        return True, [target], ["policy_deviation_grant"]
    return False, [], []


def detect(events: list[dict], ctx: DetectionContext) -> tuple[list[dict], dict[str, str]]:
    """Run Firebase Spark detection rules R01-R06 over normalized events and cluster into incidents."""
    events = sorted(events, key=lambda e: (e["event_time"], e["event_id"]))
    weights = ctx.rules["evidence_weights"]
    labels: dict[str, str] = {}

    # Track issued Firebase ID tokens with elevated claims
    sessions: dict[str, dict] = {}
    for ev in events:
        claims = ev.get("claims_snapshot") or {}
        if ev.get("issued_credential_ref") and ev.get("outcome") == "success" and claims.get("elevated_role"):
            issued = parse_time(ev["event_time"])
            exp = parse_time(ev["token_expires_at"]) if ev.get("token_expires_at") else (issued + timedelta(hours=1))
            sessions[ev["issued_credential_ref"]] = {
                "identity_id": ev.get("actor_identity") or "reports",
                "target_role": str(claims.get("elevated_role")),
                "uid": ev.get("actor_uid") or "",
                "email": ev.get("actor_email") or "",
                "claims_snapshot": dict(claims),
                "auth_time": int(ev.get("auth_time") or int(issued.timestamp())),
                "issued_at": issued,
                "expires_at": exp,
                "event_id": ev["event_id"],
                "token_available_in_memory": bool((ev.get("session_metadata") or {}).get("token_available_in_memory")),
            }

    def root_of(ev: dict) -> str | None:
        if ev.get("credential_ref") and ev["credential_ref"] in sessions:
            return sessions[ev["credential_ref"]]["identity_id"]
        deleg = ev.get("delegation_context") or {}
        if deleg.get("first_party_principal") and deleg["first_party_principal"] in IDENTITY_IDS:
            return deleg["first_party_principal"]
        return ev.get("actor_identity")

    bounds = sorted(((parse_time(at), bid) for at, bid in ctx.boundaries), key=lambda b: b[0])

    def exercise_of(ev: dict) -> str:
        if ev.get("exercise"):
            return str(ev["exercise"])
        if ev.get("attributed_exercise"):
            return str(ev["attributed_exercise"])
        t = parse_time(ev["event_time"])
        current = "initial"
        for at, bid in bounds:
            if at <= t:
                current = bid
        return current

    ev_exercise = {ev["event_id"]: exercise_of(ev) for ev in events}
    evidence: list[dict] = []
    per_root: dict[tuple, list[dict]] = {}
    seen_sources: set[tuple] = set()

    for ev in events:
        op = _match_operation(ev, ctx)
        if op:
            labels[ev["event_id"]] = f"controlled_{op['kind']}"
        elif ev.get("actor_is_operator"):
            labels[ev["event_id"]] = "authorized_operator"
        else:
            labels[ev["event_id"]] = "observed"

        t = ev["event_time"]

        # R03: Entitlement, custom claim, or Security Rules deviation outside baseline
        if ev.get("operation") in (
            "lab_entitlements.update",
            "firebase.auth.setCustomUserClaims",
            "document_service.entitlement.update",
            "firestore.rules.deploy",
        ) and ev.get("outcome") == "success":
            deviates, affected_roots, extra_ind = _config_deviation(ev, ctx.lab)
            if deviates:
                for root in affected_roots:
                    evidence.append(
                        {
                            "rule": "R03",
                            "category": "policy_deviation",
                            "event_id": ev["event_id"],
                            "time": t,
                            "root": root,
                            "indicators": ["policy_deviation_grant"] + extra_ind,
                            "description": f"Authorization baseline deviation applied to {root} ({ev['operation']}) outside maintenance",
                        }
                    )
                    # If an elevated claim was minted onto a non-analytics user, flag R02 escalation setup too
                    if (ev.get("claims_delta") or {}).get("elevated_role"):
                        evidence.append(
                            {
                                "rule": "R02",
                                "category": "unexpected_privilege_escalation",
                                "event_id": ev["event_id"],
                                "time": t,
                                "root": root,
                                "indicators": ["stale_claim_session_reuse"],
                                "target": str(ev["claims_delta"]["elevated_role"]),
                                "description": f"Elevated custom claim '{ev['claims_delta']['elevated_role']}' assigned to {root}",
                            }
                        )
            continue

        if not _recorded(ev):
            continue
        if op and op["kind"] in ("remediation", "rollback", "reset", "scenario_setup", "baseline_verification", "verification"):
            continue
        if ev.get("actor_is_operator") and (not op or op["kind"] in ("remediation", "rollback", "reset", "scenario_setup")):
            continue

        root = root_of(ev)
        if root is None:
            continue
        prof = ctx.expected["identities"].get(root, {})
        ex_id = ev_exercise[ev["event_id"]]

        # R02: Elevated ID token minted or stale elevated token reused
        if ev.get("issued_credential_ref") and ev["issued_credential_ref"] in sessions:
            sess_info = sessions[ev["issued_credential_ref"]]
            evidence.append(
                {
                    "rule": "R02",
                    "category": "unexpected_privilege_escalation",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["stale_claim_session_reuse"],
                    "target": sess_info["target_role"],
                    "description": f"{root} signed in and retained a Firebase ID token carrying elevated_role={sess_info['target_role']!r}",
                }
            )
        elif ev.get("credential_ref") and ev["credential_ref"] in sessions:
            sess_info = sessions[ev["credential_ref"]]
            evidence.append(
                {
                    "rule": "R02",
                    "category": "unexpected_privilege_escalation",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["stale_claim_session_reuse"],
                    "target": sess_info["target_role"],
                    "description": f"Retained ID token reused by {root} with elevated_role={sess_info['target_role']!r} ({ev['outcome']})",
                }
            )

        # Network / IoC checks
        net_allowed = prof.get("expected_source_cidrs") or ctx.expected_cidrs
        ip = _ip(ev.get("source_ip"))
        if not prof.get("service_account") and ip and net_allowed and not any(ip in ipaddress.ip_network(c) for c in net_allowed):
            if (root, ex_id, ev.get("source_ip")) not in seen_sources:
                seen_sources.add((root, ex_id, ev.get("source_ip")))
                evidence.append(
                    {
                        "rule": "R01",
                        "category": "unexpected_identity_behavior",
                        "event_id": ev["event_id"],
                        "time": t,
                        "root": root,
                        "indicators": ["unexpected_source"],
                        "description": f"Request for {root} originated from unexpected IP {ev.get('source_ip')}",
                    }
                )

        ind = _ioc_match(ev, ctx)
        if ind:
            evidence.append(
                {
                    "rule": "R01",
                    "category": "known_bad_indicator",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["ioc_match"],
                    "description": f"Matches indicator {ind['value']} ({ind['label']})",
                }
            )

        expected = _expected(ev, root, ctx)
        ev["_expected"] = expected
        per_root.setdefault((root, ex_id), []).append(ev)

        if not expected:
            via = " via retained elevated token" if ev.get("credential_ref") in sessions else ""
            evidence.append(
                {
                    "rule": "R01",
                    "category": "unexpected_identity_behavior",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": [],
                    "description": f"{root} executed unexpected operation {ev['operation']} ({ev['outcome']}){via}",
                }
            )
            for target in ev.get("target_resources") or []:
                is_doc_svc = target == "document-service"
                rule_id = "R05" if is_doc_svc else "R04"
                evidence.append(
                    {
                        "rule": rule_id,
                        "category": "unexpected_resource_access",
                        "event_id": ev["event_id"],
                        "time": t,
                        "root": root,
                        "indicators": [],
                        "target": target,
                        "description": f"Unexpected {ev['service']}:{ev['operation']} against {target}{via} ({ev['outcome']})",
                    }
                )
                if ev["outcome"] == "success" and target in ("sensitive-documents", "customer-records", "document-service"):
                    ind_list = ["document_service_exposed_firestore"] if is_doc_svc else ["sensitive_firestore_success"]
                    evidence.append(
                        {
                            "rule": rule_id,
                            "category": "critical_data_access",
                            "event_id": ev["event_id"],
                            "time": t,
                            "root": root,
                            "indicators": ind_list,
                            "target": target,
                            "description": f"Successful retrieval of protected synthetic Firestore data on {target}{via}",
                        }
                    )

    # R06: Bounded sliding-window burst analysis (detects Scenario 4 abnormal legitimate data collection)
    window = timedelta(seconds=ctx.burst_seconds)
    for (root, _ex), evs in per_root.items():
        prof = ctx.expected["identities"].get(root, {})
        max_rate = prof.get("max_operations_per_window")
        times = [parse_time(e["event_time"]) for e in evs]
        burst_found = None
        j = 0
        for i in range(len(evs)):
            while times[i] - times[j] > window:
                j += 1
            win = evs[j : i + 1]
            unexpected = sum(1 for e in win if not e.get("_expected"))
            denied = sum(1 for e in win if e["outcome"] == "denied")
            own = [e for e in win if e.get("actor_identity") == root]
            if root == "document-caller":
                own = list({
                    e.get("correlation_id") or e["event_id"]: e
                    for e in own
                    if e.get("service_name") == "document_service"
                    and e.get("operation") in ("document_service.process", "document_service.invoke")
                }.values())
            if unexpected >= ctx.unexpected_threshold:
                burst_found = (win, f"{unexpected} unexpected operations within {ctx.burst_seconds}s")
            elif denied >= ctx.denied_threshold:
                burst_found = (win, f"{denied} denied operations within {ctx.burst_seconds}s")
            elif max_rate is not None and len(own) > max_rate and not prof.get("service_account"):
                burst_found = (win, f"{len(own)} operations within {ctx.burst_seconds}s exceeds normal rate of {max_rate}")
            if burst_found:
                break
        if not burst_found:
            continue
        win, why = burst_found
        last = win[-1]
        evidence.append(
            {
                "rule": "R06",
                "category": "request_burst",
                "event_id": last["event_id"],
                "time": last["event_time"],
                "root": root,
                "indicators": ["burst"],
                "description": f"Abnormal request frequency: {why}",
                "window_event_ids": [e["event_id"] for e in win],
            }
        )
        expected_in_burst = [e for e in win if e.get("_expected")]
        if expected_in_burst:
            evidence.append(
                {
                    "rule": "R01",
                    "category": "unexpected_identity_behavior",
                    "event_id": last["event_id"],
                    "time": last["event_time"],
                    "root": root,
                    "indicators": [],
                    "derived_from": "R06",
                    "description": f"Behavioural deviation: {len(expected_in_burst)} baseline-permitted invocations in a suspicious burst",
                }
            )
            crit = [
                e
                for e in expected_in_burst
                if e["outcome"] == "success"
                and any(t in ("sensitive-documents", "customer-records", "document-service") for t in e.get("target_resources") or [])
            ]
            if crit:
                is_doc_svc = "document-service" in (crit[-1].get("target_resources") or [])
                evidence.append(
                    {
                        "rule": "R06",
                        "category": "critical_data_access",
                        "event_id": crit[-1]["event_id"],
                        "time": crit[-1]["event_time"],
                        "root": root,
                        "indicators": ["document_service_exposed_firestore"] if is_doc_svc else ["sensitive_firestore_success"],
                        "target": (crit[-1].get("target_resources") or [None])[0],
                        "description": f"Repeated retrieval of protected customer records via local Document Service ({len(crit)} successful invocations in burst)",
                    }
                )

    # Correlate into incident drafts
    drafts: list[dict] = []
    by_root: dict[tuple, list[dict]] = {}
    for e in evidence:
        ex_id = ev_exercise.get(e["event_id"], "initial")
        by_root.setdefault((e["root"], ex_id), []).append(e)

    ev_by_id = {e["event_id"]: e for e in events}
    merge_win = timedelta(seconds=ctx.merge_seconds)
    for (root, _ex), items in sorted(by_root.items()):
        items.sort(key=lambda x: x["time"])
        clusters: list[list[dict]] = []
        for item in items:
            if not clusters or (parse_time(item["time"]) - parse_time(clusters[-1][-1]["time"])) > merge_win:
                clusters.append([item])
            else:
                clusters[-1].append(item)
        for cluster in clusters:
            has_behavioural = any(
                e["category"] in (
                    "unexpected_identity_behavior",
                    "unexpected_privilege_escalation",
                    "unexpected_resource_access",
                    "critical_data_access",
                    "request_burst",
                )
                for e in cluster
            )
            if not has_behavioural:
                continue
            drafts.append(_build_draft(root, cluster, events, sessions, ctx, weights, ev_by_id))

    drafts.sort(key=lambda d: (d["first_evidence_at"], d["affected_identity"]))
    return drafts, labels


def severity_for(score: int, thresholds: dict) -> str:
    label = "Low"
    for name, floor in sorted(thresholds.items(), key=lambda kv: kv[1]):
        if score >= floor:
            label = name
    return label


def _build_draft(root: str, cluster: list[dict], events: list[dict], sessions: dict, ctx: DetectionContext, weights: dict, ev_by_id: dict) -> dict:
    categories = sorted({e["category"] for e in cluster})
    score = min(ctx.rules["max_score"], sum(weights.get(c, 0) for c in categories))
    severity = severity_for(score, ctx.rules["severity_thresholds"])
    rules = sorted({e["rule"] for e in cluster})
    indicators = sorted({i for e in cluster for i in e.get("indicators", [])})
    event_ids = sorted({e["event_id"] for e in cluster} | {i for e in cluster for i in e.get("window_event_ids", [])})
    supporting = sorted((ev_by_id[i] for i in event_ids if i in ev_by_id), key=lambda e: e["event_time"])

    cluster_targets = {e.get("target") for e in cluster} | {t for ev in supporting for t in (ev.get("target_resources") or [])}
    has_session = any(ev.get("credential_ref") in sessions or ev.get("issued_credential_ref") in sessions for ev in supporting)

    def matches(p: dict) -> bool:
        rules_ok = set(p["requires"]) <= set(rules) or (p.get("or_impersonation_session") and has_session)
        targets_ok = not p.get("requires_targets_any") or bool(set(p["requires_targets_any"]) & cluster_targets)
        return bool(rules_ok and targets_ok)

    pattern = next((p for p in ctx.rules["scenario_patterns"] if matches(p)), None)
    by_indicator = next((c["classification"] for c in ctx.rules.get("indicator_classifications", []) if c["indicator"] in indicators), None)
    mitre = []
    for tech in ctx.mitre["techniques"]:
        hits = [tr for tr in tech["triggers"] if tr in categories or tr in indicators]
        if hits:
            mitre.append(
                {
                    "id": tech["id"],
                    "name": tech["name"],
                    "tactics": tech["tactics"],
                    "url": tech["url"],
                    "justification": tech["justification"],
                    "matched_on": hits,
                    "basis": "observed behaviour"
                    if set(hits) & {"sensitive_firestore_success", "document_service_exposed_firestore", "policy_deviation_grant", "stale_claim_session_reuse"}
                    else "suspected technique",
                }
            )

    lab_ids = set(IDENTITY_IDS) | set(ctx.lab.resources)
    targets = sorted({t for e in supporting for t in e.get("target_resources") or [] if t in lab_ids and t != root})
    observed_success = sorted({e.get("target") for e in cluster if e["category"] == "critical_data_access" and e.get("target")})

    sess_out: list[dict] = []
    for ref, s in sessions.items():
        used = any(ev.get("credential_ref") == ref or ev.get("issued_credential_ref") == ref for ev in supporting) or s["event_id"] in event_ids
        if s["identity_id"] == root and used:
            sess_out.append(
                {
                    "id": ref,
                    "identity_id": s["identity_id"],
                    "target_role": s["target_role"],
                    "target_service_account": s["identity_id"],
                    "uid": s["uid"],
                    "email": s["email"],
                    "claims_snapshot": s["claims_snapshot"],
                    "auth_time": s["auth_time"],
                    "issued_at": s["issued_at"].isoformat(),
                    "expires_at": s["expires_at"].isoformat(),
                    "source_event_id": s["event_id"],
                    "token_available_in_memory": s["token_available_in_memory"],
                }
            )

    actors = sorted(
        {e.get("actor") for e in cluster if e.get("actor")}
        | {ev.get("actor_name") or ev.get("actor_identity") for ev in supporting if ev.get("actor_identity")}
    )
    has_success = any(ev["outcome"] == "success" for ev in supporting)
    confidence = "High" if len(categories) >= 3 and has_success else ("Medium" if len(categories) >= 2 else "Low")
    first = parse_time(cluster[0]["time"])
    last = parse_time(cluster[-1]["time"])
    title = pattern["title"] if pattern else f"Suspicious Firebase activity involving {root}"
    return {
        "affected_identity": root,
        "title": title,
        "scenario_id": pattern["scenario_id"] if pattern else None,
        "classification": pattern["classification"] if pattern else (by_indicator or "Unclassified suspicious activity"),
        "severity": severity,
        "severity_score": score,
        "rules": rules,
        "categories": categories,
        "indicators": indicators,
        "evidence": [{k: v for k, v in e.items() if k != "window_event_ids"} for e in cluster],
        "supporting_event_ids": event_ids,
        "timeline": [
            {
                "event_id": e["event_id"],
                "time": e["event_time"],
                "service": e["service"],
                "event_name": e["operation"],
                "actor": e.get("actor_identity"),
                "targets": e.get("target_resources"),
                "outcome": e["outcome"],
                "data_source": e["data_source"],
                "evidence_source": e.get("evidence_source"),
                "correlation_id": e.get("correlation_id"),
            }
            for e in supporting
        ],
        "observed_actors": actors,
        "target_resources": targets,
        "observed_critical_access": observed_success,
        "sessions": sess_out,
        "mitre": mitre,
        "confidence": confidence,
        "first_evidence_at": first.isoformat(),
        "last_evidence_at": last.isoformat(),
        "last_received_at": max((ev.get("received_time") or "" for ev in supporting), default=None) or None,
        "recommended_investigation": _investigation(categories, root, sess_out),
        "note": "Suspicious activity is not proof of compromise; severity is a heuristic score over cloud responses and trusted local telemetry.",
    }


def _investigation(categories: list[str], root: str, sessions: list) -> list[str]:
    steps = [f"Confirm with the laboratory owner whether recent activity by {root} was authorized."]
    if "policy_deviation" in categories:
        steps.append("Inspect lab_entitlements, custom claims, and Firestore Security Rules against the approved Spark baseline.")
    if "critical_data_access" in categories:
        steps.append("Identify which synthetic Firestore documents or customer records were retrieved directly or through the Document Service.")
    if sessions:
        steps.append("Review retained Firebase ID tokens; removing custom claims does not invalidate minted tokens without session_controls.")
    if "request_burst" in categories:
        steps.append("Compare request frequency against documented baseline operation rate profiles.")
    steps.append("Review attack-path analysis and counterfactual scores before authorizing containment.")
    return steps


def sessions_from_incident(incident_analysis: dict) -> list[AuthSession]:
    return [
        AuthSession(
            id=s["id"],
            identity_id=s.get("identity_id") or s.get("target_service_account") or "reports",
            target_role=s.get("target_role") or "",
            uid=s.get("uid", ""),
            email=s.get("email", ""),
            claims_snapshot=dict(s.get("claims_snapshot") or {}),
            auth_time=int(s.get("auth_time") or 0),
            issued_at=parse_time(s["issued_at"]),
            expires_at=parse_time(s["expires_at"]) if s.get("expires_at") else None,
            source_event_id=s.get("source_event_id"),
            token_available_in_memory=bool(s.get("token_available_in_memory", False)),
        )
        for s in incident_analysis.get("sessions", [])
        if s.get("id")
    ]
