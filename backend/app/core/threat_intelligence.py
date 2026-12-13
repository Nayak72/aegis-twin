"""Rule-based threat intelligence engine.

Lifecycle: planning (knowledge base files) -> collection (event sources) ->
processing (normalize, dedupe) -> analysis (rules R01-R06, correlation,
severity, MITRE) -> dissemination (incidents/dashboard) -> feedback
(verification outcomes recorded on incidents; rule files are versioned JSON).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from fnmatch import fnmatchcase
from typing import Any

from ..schemas import RoleSession
from .lab_model import LabMap, approved_policies, approved_resource_policy, approved_trust, as_utc, containment_prefix, knowledge

SERVICE_SHORT = {"s3.amazonaws.com": "S3", "dynamodb.amazonaws.com": "DynamoDB", "lambda.amazonaws.com": "Lambda",
                 "iam.amazonaws.com": "IAM", "sts.amazonaws.com": "STS", "logs.amazonaws.com": "CloudWatch Logs"}
IAM_POLICY_EVENTS = {"PutUserPolicy", "PutRolePolicy", "DeleteUserPolicy", "DeleteRolePolicy", "UpdateAssumeRolePolicy"}
BUCKET_POLICY_EVENTS = {"PutBucketPolicy", "DeleteBucketPolicy"}
SENSITIVE_KEYS = {"secretAccessKey", "sessionToken", "password", "SecretAccessKey", "SessionToken"}


def parse_time(value: str | datetime) -> datetime:
    if isinstance(value, datetime):
        return as_utc(value)
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def credential_ref(access_key_id: str | None) -> str | None:
    if not access_key_id:
        return None
    return "cred-" + hashlib.sha256(access_key_id.encode()).hexdigest()[:12]


def _redact(obj: Any) -> Any:
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if k in SENSITIVE_KEYS:
                out[k] = "[REDACTED]"
            elif k == "accessKeyId" and isinstance(v, str):
                out[k] = v[:4] + "…" + v[-4:]
            else:
                out[k] = _redact(v)
        return out
    if isinstance(obj, list):
        return [_redact(v) for v in obj]
    return obj


def _policy_document(raw: Any) -> dict | None:
    if raw is None:
        return None
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        try:
            return json.loads(urllib.parse.unquote(raw))
        except (TypeError, ValueError):
            return None


def normalize(record: dict, lab: LabMap, received: datetime, data_source: str) -> dict:
    """Normalize one CloudTrail record. Missing values stay None (never guessed)."""
    ui = record.get("userIdentity") or {}
    rp = record.get("requestParameters") or {}
    re_ = record.get("responseElements") or {}
    utype = ui.get("type")
    actor_identity, session_issuer, session_name = None, None, None
    if utype == "IAMUser":
        actor_identity = lab.logical_for_name(ui.get("userName", "")) or ui.get("arn")
    elif utype == "AssumedRole":
        issuer = (ui.get("sessionContext") or {}).get("sessionIssuer") or {}
        session_issuer = lab.logical_for_name(issuer.get("userName", "")) or issuer.get("arn")
        actor_identity = session_issuer
        session_name = (ui.get("arn") or "").split("/")[-1] or None
    elif utype == "AWSService":
        actor_identity = ui.get("invokedBy")
    elif utype == "Root":
        actor_identity = "root"
    actor_name = ui.get("userName") or ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")

    targets: list[str] = []
    target_identity = None
    object_key = None
    policy_name = rp.get("policyName")
    policy_doc = _policy_document(rp.get("policyDocument") or rp.get("bucketPolicy"))
    src = record.get("eventSource", "")
    name = record.get("eventName", "")
    if src == "s3.amazonaws.com":
        bucket = rp.get("bucketName")
        object_key = rp.get("key")
        lid = lab.logical_for_name(bucket) if bucket else None
        targets.append(lid or bucket) if (lid or bucket) else None
    elif src == "dynamodb.amazonaws.com":
        table = rp.get("tableName")
        lid = (lab.logical_for_name(table) or lab.logical_for_arn(table)) if table else None
        targets.append(lid or table) if (lid or table) else None
    elif src == "lambda.amazonaws.com":
        fn = rp.get("functionName")
        if fn:
            lid = lab.logical_for_name(fn) or lab.logical_for_arn(fn) or lab.logical_for_name(fn.split(":")[-1])
            targets.append(lid or fn)
    elif src == "iam.amazonaws.com":
        who = rp.get("userName") or rp.get("roleName")
        if who:
            target_identity = lab.logical_for_name(who) or who
            targets.append(target_identity)
    elif src == "sts.amazonaws.com" and name == "AssumeRole":
        role_arn = rp.get("roleArn")
        if role_arn:
            target_identity = lab.logical_for_arn(role_arn) or role_arn
            targets.append(target_identity)
    for res in record.get("resources") or []:
        lid = lab.logical_for_arn(res.get("ARN", ""))
        if lid and lid not in targets:
            targets.append(lid)

    error = record.get("errorCode")
    if not error:
        outcome = "success"
    elif "AccessDenied" in error or error in {"UnauthorizedOperation", "AccessDeniedException"}:
        outcome = "denied"
    else:
        outcome = "failure"

    issued_cred = credential_ref(((re_.get("credentials") or {}).get("accessKeyId")))
    event_time = parse_time(record["eventTime"])
    return {
        "event_id": record["eventID"],
        "request_id": record.get("requestID"),
        "event_time": event_time.isoformat(),
        "received_time": received.isoformat(),
        "delay_seconds": round((received - event_time).total_seconds(), 1),
        "event_source": src,
        "service": SERVICE_SHORT.get(src, src),
        "event_name": name,
        "actor_identity": actor_identity,
        "actor_arn": ui.get("arn"),
        "actor_name": actor_name,
        "actor_type": utype,
        "actor_is_operator": lab.is_operator(ui.get("arn"), actor_name, ui.get("accountId")),
        "session_issuer": session_issuer,
        "session_name": session_name,
        "credential_ref": credential_ref(ui.get("accessKeyId")),
        "issued_credential_ref": issued_cred,
        "session_duration": rp.get("durationSeconds"),
        "role_session_name": rp.get("roleSessionName"),
        "session_policy": _policy_document(rp.get("policy")),
        "target_identity": target_identity,
        "target_resources": targets,
        "object_key": object_key,
        "policy_name": policy_name,
        "policy_document": policy_doc,
        "access_key_status": rp.get("status"),
        "source_ip": record.get("sourceIPAddress"),
        "user_agent": record.get("userAgent"),
        "region": record.get("awsRegion"),
        "account_id": record.get("recipientAccountId") or ui.get("accountId"),
        "error_code": error,
        "outcome": outcome,
        "data_source": data_source,
        "raw_event_reference": f"{data_source}:{record['eventID']}",
        "read_only": record.get("readOnly"),
        "exercise": record.get("_aegis_exercise"),  # set for recorded fixture/replay runs; live events use boundaries
        "raw": _redact({k: record.get(k) for k in ("eventVersion", "eventTime", "eventSource", "eventName", "awsRegion",
                                                    "sourceIPAddress", "userAgent", "errorCode", "errorMessage",
                                                    "requestParameters", "responseElements", "userIdentity", "readOnly",
                                                    "eventCategory", "resources")}),
    }


def in_scope(ev: dict, lab: LabMap) -> bool:
    """Backend re-filter: only lab account events touching lab identities/resources."""
    if ev.get("account_id") and ev["account_id"] != lab.account_id:
        return False
    lab_ids = set(lab.names)
    return bool(ev.get("actor_identity") in lab_ids or set(ev.get("target_resources") or []) & lab_ids
                or ev.get("actor_is_operator"))


# ---------------------------------------------------------------------------------------------
@dataclass
class DetectionContext:
    lab: LabMap
    burst_seconds: int = 60
    unexpected_threshold: int = 10
    merge_seconds: int = 900
    operations: list[dict] = field(default_factory=list)  # recorded operator context
    rules: dict = field(default_factory=lambda: knowledge("threat_rules.json"))
    expected: dict = field(default_factory=lambda: knowledge("expected_behavior.json"))
    mitre: dict = field(default_factory=lambda: knowledge("mitre_mapping.json"))
    iocs: list = field(default_factory=lambda: knowledge("ioc.json")["indicators"])
    # Exercise boundaries [(at, id)]: each controlled scenario run or lab reset starts a new exercise. Evidence from
    # different exercises is never correlated into one incident.
    boundaries: list = field(default_factory=list)
    source_cidrs_override: list = field(default_factory=list)  # deployment-specific networks (AEGIS_EXPECTED_SOURCE_CIDRS)
    approved_assumptions: list = field(default_factory=lambda: knowledge("baseline_permissions.json")["approved_role_assumptions"])

    @property
    def denied_threshold(self) -> int:
        return self.rules["thresholds"]["denied_operations"]


def _recorded(ev: dict) -> bool:
    """Events from a recorded dataset (fixture run or replay) rather than the live account."""
    return bool(ev.get("exercise")) or ev.get("data_source") in ("replay", "fixture")


def _match_operation(ev: dict, ctx: DetectionContext) -> dict | None:
    """The most recent recorded operation that started before the event and matches it (setup, remediation,
    rollback and reset can all match the same policy change; the latest one is the one that caused it)."""
    t = parse_time(ev["event_time"])
    best = None
    for op in ctx.operations:
        # A recorded run's events (fixture/replay) can only be explained by operations of that same run - never by
        # live setup, remediation or verification activity that happens to overlap in time.
        if ev.get("data_source") == "replay":
            continue  # a replay re-plays recorded events only: no live operation can explain it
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
    for exp in prof["expected_operations"]:
        if exp["event_source"] != ev["event_source"] or not fnmatchcase(ev["event_name"], exp["event_name"]):
            continue
        if all(any(fnmatchcase(t, p) for p in exp["resources"]) for t in targets):
            return True
    return False


LABEL_TEXT = {"controlled_setup": "recorded scenario setup", "controlled_remediation": "recorded remediation",
              "controlled_rollback": "recorded rollback", "controlled_reset": "recorded lab reset",
              "controlled_verification": "recorded verification probe", "authorized_operator": "authorized operator",
              "observed": "not a recorded operation"}


def _changed_by(ev: dict) -> str:
    if ev.get("data_source") == "drift":
        return "found by configuration-drift check; actor unknown"
    return f"changed by {ev.get('actor_name') or ev.get('actor_arn') or 'unknown actor'}"


def _ip(value: str | None):
    """Parse an IP; AWS-internal sources such as 'lambda.amazonaws.com' return None (not checked)."""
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


def _lambda_exposes_critical(lab_resource: str) -> bool:
    return lab_resource == "aegis-document-service"


def _policy_change_status(ev: dict, lab: LabMap) -> str:
    """'approved', 'containment' or 'deviation' for an IAM inline-policy change event."""
    target = ev.get("target_identity")
    if ev["event_name"] == "UpdateAssumeRolePolicy":
        trust = approved_trust(lab, target) if target in lab.names else None
        return "approved" if trust is not None and ev.get("policy_document") == trust else "deviation"
    approved = approved_policies(lab, target) if target in lab.names else {}
    name = ev.get("policy_name") or ""
    if ev["event_name"].startswith("Put"):
        if name in approved and ev.get("policy_document") == approved[name]:
            return "approved"
        doc = ev.get("policy_document") or {}
        stmts = doc.get("Statement") or []
        stmts = stmts if isinstance(stmts, list) else [stmts]
        if name.startswith(containment_prefix()) and stmts and all(s.get("Effect") == "Deny" for s in stmts):
            return "containment"
        return "deviation"
    # Delete*: removing a non-approved policy restores baseline; removing an approved one deviates.
    return "deviation" if name in approved else "approved"


def detect(events: list[dict], ctx: DetectionContext) -> tuple[list[dict], dict[str, str]]:
    """Run rules + correlation. Returns (incident drafts, per-event classification labels)."""
    events = sorted(events, key=lambda e: (e["event_time"], e["event_id"]))
    weights = ctx.rules["evidence_weights"]
    labels: dict[str, str] = {}

    # Session map from successful AssumeRole events (handles out-of-order by pre-scanning).
    sessions: dict[str, dict] = {}
    for ev in events:
        if ev["event_name"] == "AssumeRole" and ev["outcome"] == "success" and ev.get("issued_credential_ref")                 and ev.get("actor_type") != "AWSService":  # service sessions stay attributed to the role itself
            issued = parse_time(ev["event_time"])
            duration = int(ev.get("session_duration") or 3600)
            sessions[ev["issued_credential_ref"]] = {
                "role_id": ev.get("target_identity"), "issued_to": ev.get("actor_identity"), "issued_at": issued,
                "expires_at": issued + timedelta(seconds=duration), "event_id": ev["event_id"],
                "session_name": ev.get("role_session_name"), "session_policy": ev.get("session_policy")}

    def root_of(ev: dict) -> str | None:
        if ev.get("actor_type") == "AssumedRole" and ev.get("credential_ref") in sessions:
            return sessions[ev["credential_ref"]]["issued_to"]
        return ev.get("actor_identity")

    bounds = sorted(((parse_time(at), bid) for at, bid in ctx.boundaries), key=lambda b: b[0])

    def exercise_of(ev: dict) -> str:
        if ev.get("exercise"):
            return ev["exercise"]
        # A live event already attributed to a scenario run belongs to that run's exercise. Boundaries are floored to
        # whole CloudTrail seconds, so a late event of an archived run can share the second in which the next run
        # starts; grouping it by time alone merged two runs' evidence into one incident that no run could own.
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

        # R03 also covers bucket-policy changes on lab buckets: the affected identities are the lab principals granted.
        if ev["event_source"] == "s3.amazonaws.com" and ev["event_name"] in BUCKET_POLICY_EVENTS and ev["outcome"] == "success":
            bucket = (ev.get("target_resources") or [None])[0]
            approved = approved_resource_policy(ctx.lab, bucket) if bucket in ctx.lab.names else None
            current = ev.get("policy_document") if ev["event_name"] == "PutBucketPolicy" else None
            if approved is not None and current != approved:
                stmts = (current or {}).get("Statement") or []
                granted = sorted({ctx.lab.logical_for_arn(a) for st in (stmts if isinstance(stmts, list) else [stmts])
                                  if st.get("Effect") == "Allow" and isinstance(st.get("Principal"), dict)
                                  for a in (st["Principal"].get("AWS") if isinstance(st["Principal"].get("AWS"), list)
                                            else [st["Principal"].get("AWS")]) if a} - {None})
                public = any(st.get("Effect") == "Allow" and st.get("Principal") in ("*", {"AWS": "*"})
                             for st in (stmts if isinstance(stmts, list) else [stmts]))
                for root in granted or [bucket]:
                    evidence.append({"rule": "R03", "category": "policy_deviation", "event_id": ev["event_id"], "time": t,
                                     "root": root, "indicators": ["policy_deviation_grant"] + (["public_grant"] if public else []),
                                     "description": f"{ev['event_name']} on {bucket} deviates from the approved bucket policy"
                                                    f"{' and grants PUBLIC access' if public else ''} ({_changed_by(ev)}; "
                                                    f"{LABEL_TEXT.get(labels[ev['event_id']], labels[ev['event_id']])})",
                                     "actor": ev.get("actor_name") or ev.get("actor_arn"),
                                     "authorized_actor": labels[ev["event_id"]] != "observed"})
            continue
        # R03 evaluates the resulting policy state regardless of who changed it.
        if ev["event_source"] == "iam.amazonaws.com" and ev["event_name"] in IAM_POLICY_EVENTS and ev["outcome"] == "success":
            status = _policy_change_status(ev, ctx.lab)
            if status == "deviation" and ev.get("target_identity") in ctx.lab.names:
                doc = ev.get("policy_document") or {}
                stmts = doc.get("Statement") or []
                grants = any(s.get("Effect") == "Allow" for s in (stmts if isinstance(stmts, list) else [stmts]))
                evidence.append({"rule": "R03", "category": "policy_deviation", "event_id": ev["event_id"], "time": t,
                                 "root": ev["target_identity"], "indicators": ["policy_deviation_grant"] if grants else [],
                                 "description": f"{ev['event_name']} '{ev.get('policy_name')}' on {ev['target_identity']} deviates "
                                                f"from the approved baseline ({_changed_by(ev)}; "
                                                f"{LABEL_TEXT.get(labels[ev['event_id']], labels[ev['event_id']])})",
                                 "actor": ev.get("actor_name") or ev.get("actor_arn"),
                                 "authorized_actor": labels[ev["event_id"]] != "observed"})
            continue
        if ev.get("actor_type") == "AWSService":
            # e.g. lambda.amazonaws.com assuming its execution role. AWS only allows a service to assume a role whose
            # trust policy names that service, so this is platform activity, not identity misuse.
            labels[ev["event_id"]] = "aws_service"
            continue
        if labels[ev["event_id"]] != "observed":
            continue  # recorded operator / verification / setup activity is not attacker behaviour

        root = root_of(ev)
        if root is None:
            continue
        per_root.setdefault((root, ev_exercise[ev["event_id"]]), []).append(ev)
        profile = ev.get("actor_identity")
        expected = _expected(ev, profile, ctx)
        ev["_expected"] = expected
        targets = ev.get("target_resources") or []
        via = f" (role session issued to {root})" if ev.get("actor_type") == "AssumedRole" and root != ev.get("actor_identity") else ""

        # Source context: local IOC matches and departures from the identity's expected networks (once per root+source).
        ip = _ip(ev.get("source_ip"))
        ioc = _ioc_match(ev, ctx)
        if ioc and (root, ev_exercise[ev["event_id"]], "ioc", ioc["value"]) not in seen_sources:
            seen_sources.add((root, ev_exercise[ev["event_id"]], "ioc", ioc["value"]))
            evidence.append({"rule": "R01", "category": "known_bad_indicator", "event_id": ev["event_id"], "time": t,
                             "root": root, "indicators": ["ioc_match"],
                             "description": f"Source matches local indicator {ioc['value']} – {ioc['label']} "
                                            f"(confidence {ioc['confidence']}, {ioc['source']})"})
        cidrs = (ctx.expected["identities"].get(profile or "") or {}).get("expected_source_cidrs") or []
        if cidrs and ctx.source_cidrs_override and not _recorded(ev):
            # Live events use this deployment's networks; recorded datasets keep the networks they were recorded with.
            cidrs = ctx.source_cidrs_override  # the identity is network-checked; use this deployment's networks
        if ip is not None and cidrs and not any(ip in ipaddress.ip_network(c) for c in cidrs) \
                and (root, ev_exercise[ev["event_id"]], "src", str(ip)) not in seen_sources:
            seen_sources.add((root, ev_exercise[ev["event_id"]], "src", str(ip)))
            evidence.append({"rule": "R01", "category": "unexpected_identity_behavior", "event_id": ev["event_id"], "time": t,
                             "root": root, "indicators": ["unexpected_source"],
                             "description": f"{ev['actor_identity']}{via} operated from {ip}, outside its expected networks "
                                            f"({', '.join(cidrs)})"})

        if ev["event_name"] == "AssumeRole":
            pair = [ev.get("actor_identity"), ev.get("target_identity")]
            if pair not in ctx.approved_assumptions:
                evidence.append({"rule": "R02", "category": "unexpected_role_assumption", "event_id": ev["event_id"], "time": t,
                                 "root": root, "indicators": [],
                                 "description": f"{ev['actor_identity']} {'assumed' if ev['outcome'] == 'success' else 'attempted to assume'} "
                                                f"{ev.get('target_identity')} (not in approved baseline)"})
            continue
        if expected:
            continue
        evidence.append({"rule": "R01", "category": "unexpected_identity_behavior", "event_id": ev["event_id"], "time": t,
                         "root": root, "indicators": [],
                         "description": f"{ev['service']}:{ev['event_name']} by {ev['actor_identity']}{via} is outside its expected profile ({ev['outcome']})"})
        for target in targets:
            if ev["event_source"] == "s3.amazonaws.com" and target == "aegis-sensitive-data":
                evidence.append({"rule": "R04", "category": "unexpected_resource_access", "event_id": ev["event_id"], "time": t,
                                 "root": root, "indicators": [], "target": target,
                                 "description": f"{'Read' if ev['outcome'] == 'success' else 'Attempted read'} of "
                                                f"{'sensitive object ' + ev['object_key'] if ev.get('object_key') else 'the sensitive bucket (' + ev['event_name'] + ')'}"
                                                f"{via} ({ev['outcome']})"})
                if ev["outcome"] == "success" and ev["event_name"] == "GetObject":  # listing is not data retrieval
                    evidence.append({"rule": "R04", "category": "critical_data_access", "event_id": ev["event_id"], "time": t,
                                     "root": root, "indicators": ["sensitive_s3_success"], "target": target,
                                     "description": f"Successful retrieval of sensitive S3 data{via}"})
            elif ev["event_source"] in ("dynamodb.amazonaws.com", "lambda.amazonaws.com") and target in ctx.lab.names:
                evidence.append({"rule": "R05", "category": "unexpected_resource_access", "event_id": ev["event_id"], "time": t,
                                 "root": root, "indicators": [], "target": target,
                                 "description": f"Unexpected {ev['service']}:{ev['event_name']} on {target}{via} ({ev['outcome']})"})
                if ev["outcome"] == "success" and (target == "aegis-customers" or _lambda_exposes_critical(target)):
                    ind = ["lambda_exposed_storage"] if ev["event_source"] == "lambda.amazonaws.com" else []
                    evidence.append({"rule": "R05", "category": "critical_data_access", "event_id": ev["event_id"], "time": t,
                                     "root": root, "indicators": ind, "target": target,
                                     "description": f"Successful access to critical data through {target}{via}"})

    # R06 - sliding window per root identity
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
            win = evs[j:i + 1]
            unexpected = sum(1 for e in win if not e.get("_expected"))
            denied = sum(1 for e in win if e["outcome"] == "denied")
            own = [e for e in win if e.get("actor_identity") == root]
            if unexpected >= ctx.unexpected_threshold:
                burst_found = (win, f"{unexpected} unexpected operations within {ctx.burst_seconds}s")
            elif denied >= ctx.denied_threshold:
                burst_found = (win, f"{denied} denied operations within {ctx.burst_seconds}s")
            elif max_rate is not None and len(own) > max_rate and not prof.get("service_role"):
                burst_found = (win, f"{len(own)} operations within {ctx.burst_seconds}s exceeds normal rate of {max_rate}")
            if burst_found:
                break
        if not burst_found:
            continue
        win, why = burst_found
        last = win[-1]
        evidence.append({"rule": "R06", "category": "request_burst", "event_id": last["event_id"], "time": last["event_time"],
                         "root": root, "indicators": ["burst"], "description": f"Abnormal request frequency: {why}",
                         "window_event_ids": [e["event_id"] for e in win]})
        expected_in_burst = [e for e in win if e.get("_expected")]
        if expected_in_burst:
            evidence.append({"rule": "R01", "category": "unexpected_identity_behavior", "event_id": last["event_id"],
                             "time": last["event_time"], "root": root, "indicators": [], "derived_from": "R06",
                             "description": f"Behavioural deviation: {len(expected_in_burst)} normally-permitted operations in a burst"})
            crit = [e for e in expected_in_burst if e["outcome"] == "success" and
                    any(t in ("aegis-sensitive-data", "aegis-customers") or _lambda_exposes_critical(t) for t in e.get("target_resources") or [])]
            if crit:
                evidence.append({"rule": "R06", "category": "critical_data_access", "event_id": crit[-1]["event_id"],
                                 "time": crit[-1]["event_time"], "root": root,
                                 "indicators": ["lambda_exposed_storage"] if crit[-1]["event_source"] == "lambda.amazonaws.com" else ["sensitive_s3_success"],
                                 "target": (crit[-1].get("target_resources") or [None])[0],
                                 "description": f"Repeated retrieval of critical data ({len(crit)} successful requests in the burst)"})

    # Correlate into incidents per (root identity, exercise), split by merge window.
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
    score = min(ctx.rules["max_score"], sum(weights[c] for c in categories))  # each category counted once
    severity = severity_for(score, ctx.rules["severity_thresholds"])
    rules = sorted({e["rule"] for e in cluster})
    indicators = sorted({i for e in cluster for i in e.get("indicators", [])})
    event_ids = sorted({e["event_id"] for e in cluster} | {i for e in cluster for i in e.get("window_event_ids", [])})
    ev_by_id = {e["event_id"]: e for e in events}
    supporting = [ev_by_id[i] for i in event_ids if i in ev_by_id]
    supporting.sort(key=lambda e: e["event_time"])

    cluster_targets = {e.get("target") for e in cluster} | {t for ev in supporting for t in (ev.get("target_resources") or [])}
    has_session = any(ev.get("actor_type") == "AssumedRole" and ev.get("credential_ref") in sessions for ev in supporting)

    def matches(p: dict) -> bool:
        rules_ok = set(p["requires"]) <= set(rules) or (p.get("or_role_session") and has_session)
        targets_ok = not p.get("requires_targets_any") or bool(set(p["requires_targets_any"]) & cluster_targets)
        return bool(rules_ok and targets_ok)

    pattern = next((p for p in ctx.rules["scenario_patterns"] if matches(p)), None)
    by_indicator = next((c["classification"] for c in ctx.rules.get("indicator_classifications", [])
                         if c["indicator"] in indicators), None)
    mitre = []
    for tech in ctx.mitre["techniques"]:
        hits = [tr for tr in tech["triggers"] if tr in categories or tr in indicators]
        if hits:
            mitre.append({"id": tech["id"], "name": tech["name"], "tactics": tech["tactics"], "url": tech["url"],
                          "justification": tech["justification"], "matched_on": hits,
                          "basis": "observed behaviour" if set(hits) & {"sensitive_s3_success", "policy_deviation_grant"}
                          else "suspected technique"})

    targets = sorted({t for e in supporting for t in e.get("target_resources") or [] if t in ctx.lab.names and t != root})
    observed_success = sorted({e.get("target") for e in cluster if e["category"] == "critical_data_access" and e.get("target")})
    sess = []
    for ref, s in sessions.items():
        used = any(ev.get("credential_ref") == ref for ev in supporting) or s["event_id"] in event_ids
        if s["issued_to"] == root and used:
            sess.append({"id": ref, "role_id": s["role_id"], "issued_to": s["issued_to"], "issued_at": s["issued_at"].isoformat(),
                         "expires_at": s["expires_at"].isoformat(), "source_event_id": s["event_id"],
                         "session_name": s.get("session_name"), "session_policy": s.get("session_policy")})
    actors = sorted({e.get("actor") for e in cluster if e.get("actor")} |
                    {ev.get("actor_name") or ev.get("actor_identity") for ev in supporting if ev.get("actor_identity")})
    has_success = any(ev["outcome"] == "success" for ev in supporting)
    confidence = "High" if len(categories) >= 3 and has_success else ("Medium" if len(categories) >= 2 else "Low")
    first = parse_time(cluster[0]["time"])
    last = parse_time(cluster[-1]["time"])
    title = pattern["title"] if pattern else f"Suspicious activity involving {root}"
    return {
        "affected_identity": root,
        "title": title,
        "scenario_id": pattern["scenario_id"] if pattern else None,
        "classification": pattern["classification"] if pattern else (by_indicator or "Unclassified suspicious activity"),
        "severity": severity, "severity_score": score,
        "rules": rules, "categories": categories, "indicators": indicators,
        "evidence": [{k: v for k, v in e.items() if k != "window_event_ids"} for e in cluster],
        "supporting_event_ids": event_ids,
        "timeline": [{"event_id": e["event_id"], "time": e["event_time"], "service": e["service"], "event_name": e["event_name"],
                      "actor": e.get("actor_identity"), "session": e.get("session_name"), "targets": e.get("target_resources"),
                      "outcome": e["outcome"], "data_source": e["data_source"]} for e in supporting],
        "observed_actors": actors,
        "target_resources": targets,
        "observed_critical_access": observed_success,
        "sessions": sess,
        "mitre": mitre,
        "confidence": confidence,
        "first_evidence_at": first.isoformat(), "last_evidence_at": last.isoformat(),
        "last_received_at": max((ev.get("received_time") or "" for ev in supporting), default=None) or None,
        "recommended_investigation": _investigation(categories, root, sess),
        "note": "Suspicious activity is not proof of credential theft; severity is a heuristic score, not a probability.",
    }


def _investigation(categories: list[str], root: str, sessions: list) -> list[str]:
    steps = [f"Confirm with the owner whether recent activity by {root} was expected."]
    if "policy_deviation" in categories:
        steps.append("Review who changed the IAM policy and whether a change ticket exists.")
    if "critical_data_access" in categories:
        steps.append("Identify which dummy records/objects were returned and to which source IP.")
    if sessions:
        steps.append("Review role sessions issued to this identity; removing assume permission does not revoke them.")
    if "request_burst" in categories:
        steps.append("Compare the request rate with the identity's normal baseline and application logs.")
    steps.append("Run attack-path analysis and containment simulation before choosing a response.")
    return steps


def sessions_from_incident(incident_analysis: dict) -> list[RoleSession]:
    return [RoleSession(id=s["id"], role_id=s["role_id"], issued_to=s["issued_to"], issued_at=parse_time(s["issued_at"]),
                        expires_at=parse_time(s["expires_at"]) if s.get("expires_at") else None, source_event_id=s.get("source_event_id"),
                        session_name=s.get("session_name"), session_policy=s.get("session_policy"))
            for s in incident_analysis.get("sessions", []) if s.get("role_id")]
