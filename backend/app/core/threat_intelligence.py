"""GCP threat intelligence engine: Cloud Audit Log / Cloud Run normalization, attribution, and R01-R06 rules."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from typing import Any

from ..schemas import ImpersonationSession
from .lab_model import IDENTITY_IDS, LabMap, approved_resource_bindings, approved_sa_bindings, as_utc, knowledge, principal_email

SERVICE_SHORT = {
    "storage.googleapis.com": "Cloud Storage",
    "firestore.googleapis.com": "Firestore",
    "run.googleapis.com": "Cloud Run",
    "iam.googleapis.com": "Cloud IAM",
    "iamcredentials.googleapis.com": "IAM Credentials",
    "document_service": "Document Service",
}

SENSITIVE_KEYS = {
    "access_token",
    "accessToken",
    "id_token",
    "idToken",
    "refresh_token",
    "private_key",
    "authorization",
    "Authorization",
    "token",
    "secret",
    "password",
}


def parse_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return as_utc(value)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def credential_ref(identifier: str | None) -> str | None:
    if not identifier:
        return None
    return "cred-" + hashlib.sha256(identifier.encode()).hexdigest()[:12]


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def _extract_iam_delta_members(proto: dict) -> list[dict[str, str]]:
    """Extract binding deltas from Cloud IAM SetIamPolicy audit payloads."""
    out: list[dict[str, str]] = []
    sd = proto.get("serviceData") or {}
    pdiff = sd.get("policyDelta") or {}
    for bd in pdiff.get("bindingDeltas") or []:
        if bd.get("role") and bd.get("member"):
            out.append({"action": bd.get("action", "ADD"), "role": bd["role"], "member": bd["member"]})
    if out:
        return out
    req = proto.get("request") or {}
    pol = req.get("policy") or {}
    for b in pol.get("bindings") or []:
        for m in b.get("members") or []:
            out.append({"action": "SET", "role": b.get("role", ""), "member": m})
    return out


def _canonical_operation(service_name: str, method_name: str, authz_info: list[dict], json_payload: dict) -> str:
    if authz_info:
        perm = authz_info[0].get("permission")
        if perm:
            return perm
    if method_name:
        if method_name == "GenerateAccessToken":
            return "iam.serviceAccounts.getAccessToken"
        if method_name == "GenerateIdToken":
            return "iam.serviceAccounts.getOpenIdToken"
        return method_name
    if json_payload.get("event"):
        return str(json_payload["event"])
    return f"{service_name}:unknown"


def _canonical_event_id(record: dict, service_name: str, method_name: str, ts_iso: str, resource_name: str) -> str:
    """Deterministic deduplication identity shared between Pub/Sub push/pull and Cloud Logging API fallback."""
    if record.get("event_id"):
        return str(record["event_id"])
    insert_id = record.get("insertId") or ""
    log_name = record.get("logName") or ""
    if insert_id:
        raw = f"{log_name}|{insert_id}|{ts_iso}"
        return "gcp-" + hashlib.sha256(raw.encode()).hexdigest()[:24]
    raw = f"{service_name}|{method_name}|{ts_iso}|{resource_name}|{record.get('trace','')}"
    return "gcp-" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def normalize(record: dict, lab: LabMap, received: datetime, data_source: str) -> dict:
    """Normalize a Google Cloud Logging Entry (Audit Log or trusted application telemetry) into canonical form."""
    proto = record.get("protoPayload") or {}
    res_block = record.get("resource") or {}
    res_labels = res_block.get("labels") or {}
    json_payload = record.get("jsonPayload") or {}
    http_req = record.get("httpRequest") or {}

    service_name = proto.get("serviceName") or (
        "document_service" if (json_payload.get("service") == "document_service" or res_block.get("type") == "cloud_run_revision") else ""
    )
    method_name = proto.get("methodName") or json_payload.get("event") or http_req.get("requestMethod") or ""
    auth_info = proto.get("authenticationInfo") or {}
    authz_info = proto.get("authorizationInfo") or []
    req_meta = proto.get("requestMetadata") or {}
    proto_res_name = proto.get("resourceName") or ""

    # Determine principal safely: audit authenticationInfo OR trusted OIDC-verified jsonPayload principal
    actor_email = auth_info.get("principalEmail") or json_payload.get("authenticated_principal") or ""
    actor_identity = lab.logical_for_name(actor_email) or (actor_email or None)

    delegations = auth_info.get("serviceAccountDelegationInfo") or []
    delegation_context = None
    if delegations:
        first_leg = (delegations[0].get("firstPartyPrincipal") or {}).get("principalEmail") or actor_email
        delegation_context = {
            "first_party_principal": lab.logical_for_name(first_leg) or first_leg,
            "chain": delegations,
        }

    # Resolve project ID strictly from resource labels or proto resource name
    project_id = (
        res_labels.get("project_id")
        or record.get("project_id")
        or (proto_res_name.split("/")[1] if proto_res_name.startswith("projects/") and len(proto_res_name.split("/")) > 1 else None)
    )

    targets: list[str] = []
    target_identity = None
    object_key = None

    bucket = res_labels.get("bucket_name") or record.get("bucket_name")
    if bucket:
        lid = lab.logical_for_name(bucket) or bucket
        targets.append(lid)
        if "/objects/" in proto_res_name:
            object_key = proto_res_name.split("/objects/", 1)[1]
    elif res_labels.get("service_name") or service_name in ("run.googleapis.com", "document_service"):
        svc_name = res_labels.get("service_name") or json_payload.get("service_name") or lab.names.get("document-service")
        if svc_name:
            lid = lab.logical_for_name(svc_name) or svc_name
            targets.append(lid)
    elif service_name == "firestore.googleapis.com":
        db_name = res_labels.get("database_id") or "(default)"
        lid = "firestore-db" if db_name == lab.names.get("firestore-db", "(default)") else db_name
        targets.append(lid)
    elif service_name == "iamcredentials.googleapis.com":
        lid = lab.logical_for_resource_name(proto_res_name)
        if lid:
            target_identity = lid
            targets.append(lid)
    elif proto_res_name:
        lid = lab.logical_for_resource_name(proto_res_name)
        if lid:
            if lid in IDENTITY_IDS:
                target_identity = lid
            targets.append(lid)

    if service_name in ("iam.googleapis.com", "cloudresourcemanager.googleapis.com", "storage.googleapis.com", "run.googleapis.com") and "SetIamPolicy" in method_name:
        lid = lab.logical_for_resource_name(proto_res_name)
        if lid and lid not in targets:
            targets.append(lid)
        if lid in IDENTITY_IDS:
            target_identity = lid

    # Outcome determination
    status_block = proto.get("status") or {}
    status_code = status_block.get("code")
    http_status = http_req.get("status") or json_payload.get("status_code")
    granted_flags = [a.get("granted") for a in authz_info if "granted" in a]
    if granted_flags and False in granted_flags:
        outcome = "denied"
    elif status_code in (7, "PERMISSION_DENIED") or http_status in (401, 403):
        outcome = "denied"
    elif status_code not in (None, 0, "OK") or (http_status and int(http_status) >= 400):
        outcome = "failure"
    else:
        outcome = "success"

    ts_raw = record.get("timestamp") or record.get("receiveTimestamp") or received.isoformat()
    event_time = parse_time(ts_raw)
    operation = _canonical_operation(service_name, method_name, authz_info, json_payload)
    event_id = _canonical_event_id(record, service_name, operation, event_time.isoformat(), proto_res_name)

    req_id = json_payload.get("correlation_id") or record.get("trace") or record.get("insertId")
    cred_id = record.get("_token_ref") or ((proto.get("response") or {}).get("token_ref"))
    token_exp = (proto.get("response") or {}).get("expireTime") or record.get("_token_expires_at")

    return {
        "event_id": event_id,
        "request_id": req_id,
        "correlation_id": json_payload.get("correlation_id") or record.get("_correlation_id"),
        "trace": record.get("trace"),
        "insert_id": record.get("insertId"),
        "log_name": record.get("logName"),
        "event_time": event_time.isoformat(),
        "received_time": received.isoformat(),
        "delay_seconds": round((received - event_time).total_seconds(), 1),
        "provider": "gcp",
        "event_source": service_name,
        "service_name": service_name,
        "service": SERVICE_SHORT.get(service_name, service_name or "GCP"),
        "event_name": operation,
        "operation": operation,
        "method_name": method_name,
        "actor_identity": actor_identity,
        "actor_email": actor_email or None,
        "actor_name": principal_email(actor_email) or None,
        "actor_is_operator": lab.is_operator(actor_email, None, project_id),
        # Only well-defined policy reads are safe to discard as controller discovery.
        # Token minting and other Get* operations may themselves change security state.
        "read_only": method_name in {
            "GetIamPolicy", "google.iam.admin.v1.GetIamPolicy",
            "google.cloud.run.v2.Services.GetIamPolicy", "storage.buckets.getIamPolicy",
        },
        "delegation_context": delegation_context,
        "credential_ref": record.get("_used_token_ref"),
        "issued_credential_ref": cred_id,
        "token_expires_at": token_exp,
        "target_identity": target_identity,
        "target_resources": targets,
        "resource_name": proto_res_name,
        "object_key": object_key,
        "iam_deltas": _extract_iam_delta_members(proto) if "SetIamPolicy" in method_name else [],
        "source_ip": req_meta.get("callerIp") or http_req.get("remoteIp"),
        "user_agent": req_meta.get("callerSuppliedUserAgent") or http_req.get("userAgent"),
        "project_id": project_id,
        "outcome": outcome,
        "data_source": data_source,
        "raw_event_reference": f"{data_source}:{event_id}",
        "exercise": record.get("_aegis_exercise"),
        "attributed_exercise": record.get("attributed_exercise"),
        "raw": _redact(
            {
                "logName": record.get("logName"),
                "insertId": record.get("insertId"),
                "timestamp": ts_raw,
                "resource": res_block,
                "protoPayload": proto,
                "jsonPayload": json_payload,
                "httpRequest": http_req,
                "trace": record.get("trace"),
            }
        ),
    }


def in_scope(ev: dict, lab: LabMap) -> bool:
    """Backend scope filter: only events from our dedicated project touching lab identities or resources."""
    if ev.get("project_id") and ev["project_id"] != lab.project_id:
        return False
    lab_ids = set(IDENTITY_IDS) | set(lab.names)
    return bool(
        ev.get("actor_identity") in lab_ids
        or set(ev.get("target_resources") or []) & lab_ids
        or ev.get("actor_is_operator")
    )


@dataclass
class DetectionContext:
    lab: LabMap
    burst_seconds: int = 60
    unexpected_threshold: int = 10
    merge_seconds: int = 900
    operations: list[dict] = field(default_factory=list)
    rules: dict = field(default_factory=lambda: knowledge("threat_rules.json"))
    expected: dict = field(default_factory=lambda: knowledge("expected_behavior.json"))
    mitre: dict = field(default_factory=lambda: knowledge("mitre_mapping.json"))
    iocs: list = field(default_factory=lambda: knowledge("ioc.json")["indicators"])
    boundaries: list = field(default_factory=list)
    source_cidrs_override: list = field(default_factory=list)

    @property
    def denied_threshold(self) -> int:
        return self.rules["thresholds"]["denied_operations"]


def _recorded(ev: dict) -> bool:
    return bool(ev.get("exercise")) or ev.get("data_source") in ("replay", "fixture")


def _match_operation(ev: dict, ctx: DetectionContext) -> dict | None:
    t = parse_time(ev["event_time"])
    best = None
    for op in ctx.operations:
        if ev.get("data_source") == "replay":
            continue
        if ev.get("exercise") and op.get("exercise") != ev["exercise"]:
            continue
        start, end = parse_time(op["window_start"]), parse_time(op["window_end"])
        if not (start <= t <= end):
            continue
        if any(all(ev.get(k) == v for k, v in m.items()) for m in op.get("match", [])):
            if best is None or start > parse_time(best["window_start"]):
                best = op
    return best


def _expected(ev: dict, profile_id: str | None, ctx: DetectionContext) -> bool:
    prof = ctx.expected["identities"].get(profile_id or "")
    if prof is None:
        return False
    targets = ev.get("target_resources") or ["*"]
    svc = ev.get("service_name") or ev.get("event_source") or ""
    op = ev.get("operation") or ev.get("event_name") or ""
    for exp in prof.get("expected_operations", []):
        if exp["service_name"] not in ("*", svc):
            continue
        if not any(fnmatchcase(op, pat) for pat in exp.get("operations", [])):
            continue
        if all(any(fnmatchcase(t, p) for p in exp["resources"]) for t in targets):
            return True
    return False


LABEL_TEXT = {
    "controlled_setup": "recorded scenario setup",
    "controlled_remediation": "recorded remediation",
    "controlled_rollback": "recorded rollback",
    "controlled_reset": "recorded lab reset",
    "controlled_verification": "recorded verification probe",
    "authorized_operator": "authorized operator",
    "observed": "not a recorded operation",
}


def _changed_by(ev: dict) -> str:
    if ev.get("data_source") == "drift":
        return "found by configuration-drift check; actor unknown"
    return f"changed by {ev.get('actor_email') or ev.get('actor_identity') or 'unknown actor'}"


def _ip(value: str | None):
    try:
        return ipaddress.ip_address(value) if value else None
    except ValueError:
        return None


def _ioc_match(ev: dict, ctx: DetectionContext) -> dict | None:
    ip = _ip(ev.get("source_ip"))
    agent = (ev.get("user_agent") or "").lower()
    for ind in ctx.iocs:
        if ind["type"] == "ipv4-cidr" and ip is not None and ip in ipaddress.ip_network(ind["value"]):
            return ind
        if ind["type"] == "user-agent-substring" and ind["value"].lower() in agent:
            return ind
    return None


def _iam_delta_deviates(ev: dict, lab: LabMap) -> tuple[bool, list[str], list[str]]:
    """Inspect SetIamPolicy deltas against approved resource/SA bindings."""
    targets = ev.get("target_resources") or []
    tgt = targets[0] if targets else None
    if not tgt:
        return False, [], []
    if tgt in ("sensitive-bucket", "report-bucket", "document-service"):
        approved = {(b.role, m) for b in approved_resource_bindings(lab, tgt) for m in b.members}
    elif tgt in IDENTITY_IDS:
        approved = {(b.role, m) for b in approved_sa_bindings(lab, tgt) for m in b.members}
    else:
        return False, [], []

    deltas = ev.get("iam_deltas") or []
    non_approved_roots: list[str] = []
    public_grant = False
    for d in deltas:
        pair = (d.get("role", ""), d.get("member", ""))
        if pair[1] in ("allUsers", "allAuthenticatedUsers"):
            public_grant = True
        if d.get("action", "ADD") in ("ADD", "SET") and pair not in approved:
            lid = lab.logical_for_name(pair[1])
            non_approved_roots.append(lid or tgt)
    return bool(non_approved_roots or public_grant), sorted(set(non_approved_roots)), (["public_grant"] if public_grant else [])


def detect(events: list[dict], ctx: DetectionContext) -> tuple[list[dict], dict[str, str]]:
    """Run GCP threat-intelligence detection rules R01-R06 and cluster into incident drafts."""
    events = sorted(events, key=lambda e: (e["event_time"], e["event_id"]))
    weights = ctx.rules["evidence_weights"]
    labels: dict[str, str] = {}

    # Pre-scan issued impersonation token events
    sessions: dict[str, dict] = {}
    for ev in events:
        if ev.get("service_name") == "iamcredentials.googleapis.com" and ev.get("outcome") == "success" and ev.get("issued_credential_ref"):
            issued = parse_time(ev["event_time"])
            exp = parse_time(ev["token_expires_at"]) if ev.get("token_expires_at") else (issued + timedelta(minutes=15))
            sessions[ev["issued_credential_ref"]] = {
                "target_service_account": ev.get("target_identity") or "analytics",
                "source_identity": ev.get("actor_identity") or "reports",
                "issued_at": issued,
                "expires_at": exp,
                "event_id": ev["event_id"],
            }

    def root_of(ev: dict) -> str | None:
        if ev.get("credential_ref") and ev["credential_ref"] in sessions:
            return sessions[ev["credential_ref"]]["source_identity"]
        deleg = ev.get("delegation_context") or {}
        if deleg.get("first_party_principal") and deleg["first_party_principal"] in IDENTITY_IDS:
            return deleg["first_party_principal"]
        return ev.get("actor_identity")

    bounds = sorted(((parse_time(at), bid) for at, bid in ctx.boundaries), key=lambda b: b[0])

    def exercise_of(ev: dict) -> str:
        if ev.get("exercise"):
            return ev["exercise"]
        if ev.get("attributed_exercise"):
            return ev["attributed_exercise"]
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

        # R03: IAM SetIamPolicy deviations on lab resources or SAs
        if "SetIamPolicy" in (ev.get("method_name") or "") and ev.get("outcome") == "success":
            deviates, affected_roots, extra_ind = _iam_delta_deviates(ev, ctx.lab)
            if deviates:
                tgt = (ev.get("target_resources") or ["project"])[0]
                for root in affected_roots or [tgt]:
                    evidence.append(
                        {
                            "rule": "R03",
                            "category": "policy_deviation",
                            "event_id": ev["event_id"],
                            "time": t,
                            "root": root,
                            "indicators": ["policy_deviation_grant"] + extra_ind,
                            "description": (
                                f"SetIamPolicy on {tgt} deviates from the approved baseline ({_changed_by(ev)}; "
                                f"{LABEL_TEXT.get(labels[ev['event_id']], labels[ev['event_id']])})"
                            ),
                            "actor": ev.get("actor_email") or ev.get("actor_identity"),
                            "authorized_actor": labels[ev["event_id"]] != "observed",
                        }
                    )
            continue

        if labels[ev["event_id"]] != "observed":
            continue

        root = root_of(ev)
        if not root:
            continue
        per_root.setdefault((root, ev_exercise[ev["event_id"]]), []).append(ev)
        profile = ev.get("actor_identity")
        expected = _expected(ev, profile, ctx)
        ev["_expected"] = expected
        targets = ev.get("target_resources") or []
        via = f" (impersonated token issued to {root})" if ev.get("credential_ref") in sessions else ""

        # Source context & local IOC match
        ip = _ip(ev.get("source_ip"))
        ioc = _ioc_match(ev, ctx)
        if ioc and (root, ev_exercise[ev["event_id"]], "ioc", ioc["value"]) not in seen_sources:
            seen_sources.add((root, ev_exercise[ev["event_id"]], "ioc", ioc["value"]))
            evidence.append(
                {
                    "rule": "R01",
                    "category": "known_bad_indicator",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["ioc_match"],
                    "description": f"Source matches indicator {ioc['value']} – {ioc['label']} ({ioc['confidence']})",
                }
            )
        cidrs = (ctx.expected["identities"].get(profile or "") or {}).get("expected_source_cidrs") or []
        if cidrs and ctx.source_cidrs_override and not _recorded(ev):
            cidrs = ctx.source_cidrs_override
        if ip is not None and cidrs and not any(ip in ipaddress.ip_network(c) for c in cidrs) and (
            root,
            ev_exercise[ev["event_id"]],
            "src",
            str(ip),
        ) not in seen_sources:
            seen_sources.add((root, ev_exercise[ev["event_id"]], "src", str(ip)))
            evidence.append(
                {
                    "rule": "R01",
                    "category": "unexpected_identity_behavior",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["unexpected_source"],
                    "description": f"{ev.get('actor_identity')}{via} operated from {ip}, outside expected CIDRs ({', '.join(cidrs)})",
                }
            )

        # R02: Service account impersonation via IAM Credentials API
        if ev.get("service_name") == "iamcredentials.googleapis.com":
            evidence.append(
                {
                    "rule": "R02",
                    "category": "unexpected_impersonation",
                    "event_id": ev["event_id"],
                    "time": t,
                    "root": root,
                    "indicators": ["unexpected_impersonation"],
                    "description": (
                        f"{ev.get('actor_identity')} {'minted temporary credential for' if ev['outcome'] == 'success' else 'attempted impersonation of'} "
                        f"{ev.get('target_identity') or 'service account'}"
                    ),
                }
            )
            continue

        if expected:
            continue

        # R01: unexpected operation
        evidence.append(
            {
                "rule": "R01",
                "category": "unexpected_identity_behavior",
                "event_id": ev["event_id"],
                "time": t,
                "root": root,
                "indicators": [],
                "description": f"{ev['service']}:{ev['operation']} by {ev.get('actor_identity')}{via} is outside expected profile ({ev['outcome']})",
            }
        )

        # R04 & R05: unexpected GCS / Firestore / Cloud Run access
        for target in targets:
            if ev.get("service_name") == "storage.googleapis.com" and target == "sensitive-bucket":
                evidence.append(
                    {
                        "rule": "R04",
                        "category": "unexpected_resource_access",
                        "event_id": ev["event_id"],
                        "time": t,
                        "root": root,
                        "indicators": [],
                        "target": target,
                        "description": (
                            f"{'Read' if ev['outcome'] == 'success' else 'Attempted read'} of "
                            f"{'sensitive object ' + ev['object_key'] if ev.get('object_key') else 'sensitive bucket'}{via} ({ev['outcome']})"
                        ),
                    }
                )
                if ev["outcome"] == "success" and ev.get("operation") == "storage.objects.get":
                    evidence.append(
                        {
                            "rule": "R04",
                            "category": "critical_data_access",
                            "event_id": ev["event_id"],
                            "time": t,
                            "root": root,
                            "indicators": ["sensitive_gcs_success"],
                            "target": target,
                            "description": f"Successful retrieval of sensitive Cloud Storage data{via}",
                        }
                    )
            elif ev.get("service_name") in ("firestore.googleapis.com", "run.googleapis.com", "document_service"):
                evidence.append(
                    {
                        "rule": "R05",
                        "category": "unexpected_resource_access",
                        "event_id": ev["event_id"],
                        "time": t,
                        "root": root,
                        "indicators": [],
                        "target": target,
                        "description": f"Unexpected {ev['service']}:{ev['operation']} on {target}{via} ({ev['outcome']})",
                    }
                )
                if ev["outcome"] == "success" and target in ("firestore-db", "document-service"):
                    ind = ["cloud_run_exposed_storage"] if target == "document-service" else []
                    evidence.append(
                        {
                            "rule": "R05",
                            "category": "critical_data_access",
                            "event_id": ev["event_id"],
                            "time": t,
                            "root": root,
                            "indicators": ind,
                            "target": target,
                            "description": f"Successful access to protected customer data via {target}{via}",
                        }
                    )

    # R06: bounded sliding-window burst analysis per root identity
    window = timedelta(seconds=ctx.burst_seconds)
    for (root, _exercise), evs in per_root.items():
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
                and any(t in ("sensitive-bucket", "firestore-db", "document-service") for t in e.get("target_resources") or [])
            ]
            if crit:
                evidence.append(
                    {
                        "rule": "R06",
                        "category": "critical_data_access",
                        "event_id": crit[-1]["event_id"],
                        "time": crit[-1]["event_time"],
                        "root": root,
                        "indicators": ["cloud_run_exposed_storage"] if "document-service" in (crit[-1].get("target_resources") or []) else ["sensitive_gcs_success"],
                        "target": (crit[-1].get("target_resources") or [None])[0],
                        "description": f"Repeated retrieval of protected data ({len(crit)} successful invocations in burst)",
                    }
                )

    # Correlate evidence into incidents
    drafts = []
    by_root: dict[tuple, list[dict]] = {}
    for e in evidence:
        by_root.setdefault((e["root"], ev_exercise.get(e["event_id"], "initial")), []).append(e)
    for (root, _exercise), items in by_root.items():
        items.sort(key=lambda e: e["time"])
        clusters: list[list[dict]] = [[items[0]]]
        for e in items[1:]:
            if parse_time(e["time"]) - parse_time(clusters[-1][-1]["time"]) > timedelta(seconds=ctx.merge_seconds):
                clusters.append([e])
            else:
                clusters[-1].append(e)
        for cluster in clusters:
            drafts.append(_build_draft(root, cluster, events, sessions, ctx, weights))
    return drafts, labels


def severity_for(score: int, thresholds: dict) -> str:
    level = "Low"
    for name, minimum in sorted(thresholds.items(), key=lambda kv: kv[1]):
        if score >= minimum:
            level = name
    return level


def _build_draft(root: str, cluster: list[dict], events: list[dict], sessions: dict, ctx: DetectionContext, weights: dict) -> dict:
    categories = sorted({e["category"] for e in cluster})
    score = min(ctx.rules["max_score"], sum(weights.get(c, 0) for c in categories))
    severity = severity_for(score, ctx.rules["severity_thresholds"])
    rules = sorted({e["rule"] for e in cluster})
    indicators = sorted({i for e in cluster for i in e.get("indicators", [])})
    event_ids = sorted({e["event_id"] for e in cluster} | {i for e in cluster for i in e.get("window_event_ids", [])})
    ev_by_id = {e["event_id"]: e for e in events}
    supporting = sorted((ev_by_id[i] for i in event_ids if i in ev_by_id), key=lambda e: e["event_time"])

    cluster_targets = {e.get("target") for e in cluster} | {t for ev in supporting for t in (ev.get("target_resources") or [])}
    has_session = any(ev.get("credential_ref") in sessions for ev in supporting)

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
                    if set(hits) & {"sensitive_gcs_success", "policy_deviation_grant", "unexpected_impersonation"}
                    else "suspected technique",
                }
            )

    lab_ids = set(IDENTITY_IDS) | set(ctx.lab.names)
    targets = sorted({t for e in supporting for t in e.get("target_resources") or [] if t in lab_ids and t != root})
    observed_success = sorted({e.get("target") for e in cluster if e["category"] == "critical_data_access" and e.get("target")})
    sess = []
    for ref, s in sessions.items():
        used = any(ev.get("credential_ref") == ref for ev in supporting) or s["event_id"] in event_ids
        if s["source_identity"] == root and used:
            sess.append(
                {
                    "id": ref,
                    "target_service_account": s["target_service_account"],
                    "target_email": ctx.lab.sa_email(s["target_service_account"]) if s["target_service_account"] in ctx.lab.names else "",
                    "source_identity": s["source_identity"],
                    "issued_at": s["issued_at"].isoformat(),
                    "expires_at": s["expires_at"].isoformat(),
                    "source_event_id": s["event_id"],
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
    title = pattern["title"] if pattern else f"Suspicious GCP activity involving {root}"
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
                "correlation_id": e.get("correlation_id"),
            }
            for e in supporting
        ],
        "observed_actors": actors,
        "target_resources": targets,
        "observed_critical_access": observed_success,
        "sessions": sess,
        "mitre": mitre,
        "confidence": confidence,
        "first_evidence_at": first.isoformat(),
        "last_evidence_at": last.isoformat(),
        "last_received_at": max((ev.get("received_time") or "" for ev in supporting), default=None) or None,
        "recommended_investigation": _investigation(categories, root, sess),
        "note": "Suspicious activity is not proof of compromise; severity is a heuristic score, not a probability.",
    }


def _investigation(categories: list[str], root: str, sessions: list) -> list[str]:
    steps = [f"Confirm with the laboratory owner whether recent activity by {root} was authorized."]
    if "policy_deviation" in categories:
        steps.append("Inspect Cloud Audit Log SetIamPolicy principal and etag changes against approved Terraform state.")
    if "critical_data_access" in categories:
        steps.append("Identify which synthetic objects or customer records were accessed and validate Cloud Run/GCS logs.")
    if sessions:
        steps.append("Review impersonation credentials; removing Token Creator does not revoke unexpired short-lived tokens.")
    if "request_burst" in categories:
        steps.append("Compare request frequency against documented baseline burst thresholds.")
    steps.append("Inspect attack-path analysis and counterfactual simulation before executing containment.")
    return steps


def sessions_from_incident(incident_analysis: dict) -> list[ImpersonationSession]:
    return [
        ImpersonationSession(
            id=s["id"],
            target_service_account=s["target_service_account"],
            target_email=s.get("target_email", ""),
            source_identity=s["source_identity"],
            issued_at=parse_time(s["issued_at"]),
            expires_at=parse_time(s["expires_at"]) if s.get("expires_at") else None,
            source_event_id=s.get("source_event_id"),
        )
        for s in incident_analysis.get("sessions", [])
        if s.get("target_service_account")
    ]
