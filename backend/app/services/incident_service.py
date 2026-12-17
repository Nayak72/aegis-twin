"""Incident workflow orchestration. Route handlers stay thin; all business logic lives here and in core/."""
from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timedelta

from sqlalchemy import func, select, update

from ..core import reporting
from ..core.attack_analysis import path_elements
from ..core.changes import describe_op, environment_revision, inverse_ops, results_match_operations, snapshot_targets
from ..core.lab_model import approved_project_bindings, approved_resource_bindings, approved_sa_bindings, as_utc, utcnow
from ..core.safety import SafetyError, approval_expiry, new_token, tokens_match, validate_ops, validate_project
from ..core.simulator import IncidentContext, analyze_environment, run_simulation
from ..core.threat_intelligence import DetectionContext, detect, in_scope, normalize, parse_time, sessions_from_incident
from ..core.twin import to_cytoscape
from ..core.verification import verify as run_verification
from ..database import session_scope
from ..errors import ServiceError, bad_request, conflict, not_found
from ..models import ActionRow, EventRow, IncidentRow, OperationRow, SimulationRow, VerificationRow
from ..schemas import ApproveRequest, ChangeOp, FeedbackRequest, RemediateRequest, RollbackRequest, VerifyRequest
from .runtime import Runtime

log = logging.getLogger("aegistwin.incidents")
_detection_lock = threading.Lock()  # API replays and the Pub/Sub consumer thread may detect concurrently

TRANSITIONS = {
    "DETECTED": {"ANALYZED", "CLOSED"},
    "ANALYZED": {"ANALYZED", "SIMULATED", "CLOSED"},
    "SIMULATED": {"ANALYZED", "SIMULATED", "APPROVED", "CLOSED"},
    "APPROVED": {"ANALYZED", "SIMULATED", "APPROVED", "EXECUTED", "FAILED", "CLOSED"},
    "EXECUTED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"},
    "VERIFIED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "CLOSED", "ROLLED_BACK"},
    "PARTIALLY_CONTAINED": {"ANALYZED", "SIMULATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "CLOSED", "ROLLED_BACK"},
    "FAILED": {"ANALYZED", "SIMULATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "CLOSED", "ROLLED_BACK"},
    "ROLLED_BACK": {"ANALYZED", "SIMULATED", "CLOSED"},
    "CLOSED": set(),
}
POST_EXECUTION = {"EXECUTED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "CLOSED"}


def _iso(dt: datetime | None) -> str | None:
    return as_utc(dt).isoformat() if dt else None


def transition(row: IncidentRow, new_status: str) -> None:
    if new_status not in TRANSITIONS.get(row.status, set()):
        raise conflict("invalid_transition", f"cannot move incident from {row.status} to {new_status}")
    analysis = json.loads(row.analysis_json or "{}")
    analysis.setdefault("stage_times", {})[new_status] = utcnow().isoformat()
    row.analysis_json = json.dumps(analysis)
    row.status = new_status
    row.updated_at = utcnow()


def incident_dict(row: IncidentRow) -> dict:
    return {"id": row.id, "title": row.title, "scenario_id": row.scenario_id, "affected_identity": row.affected_identity,
            "severity": row.severity, "severity_score": row.severity_score, "status": row.status,
            "evidence": json.loads(row.evidence_json), "mitre": json.loads(row.mitre_json),
            "analysis": json.loads(row.analysis_json or "{}"), "mode": row.mode, "detected_at": _iso(row.detected_at),
            "updated_at": _iso(row.updated_at)}


def incident_summary(row: IncidentRow) -> dict:
    ev = json.loads(row.evidence_json)
    return {"id": row.id, "title": row.title, "scenario_id": row.scenario_id, "affected_identity": row.affected_identity,
            "severity": row.severity, "severity_score": row.severity_score, "status": row.status, "mode": row.mode,
            "detected_at": _iso(row.detected_at), "updated_at": _iso(row.updated_at),
            "classification": ev.get("classification"), "mitre": [m["id"] for m in json.loads(row.mitre_json)],
            "rules": ev.get("rules"), "event_count": len(ev.get("supporting_event_ids", [])), "confidence": ev.get("confidence"),
            "data_sources": sorted({t.get("data_source") for t in ev.get("timeline", []) if t.get("data_source")}),
            "analyzed": "attack" in json.loads(row.analysis_json or "{}")}


def event_dict(row: EventRow) -> dict:
    d = json.loads(row.normalized_data_json)
    d.pop("raw", None)
    d["id"] = row.id
    return d


def sim_dict(row: SimulationRow) -> dict:
    return {"id": row.id, "incident_id": row.incident_id, "environment_revision": row.environment_revision,
            "strategy_type": row.strategy_type, "strategy_name": row.strategy_name, "risk_reduction": row.risk_reduction,
            "disruption": row.disruption, "score": row.score, "applicable": row.applicable, "recommended": row.recommended,
            "result": json.loads(row.result_json), "created_at": _iso(row.created_at)}


def action_dict(row: ActionRow) -> dict:
    return {"id": row.id, "incident_id": row.incident_id, "simulation_id": row.simulation_id,
            "approval_status": row.approval_status, "execution_status": row.execution_status,
            "planned_changes": json.loads(row.planned_changes_json), "execution_result": json.loads(row.execution_result_json or "{}"),
            "snapshot_reference": row.snapshot_reference, "approved_by": row.approved_by,
            "environment_revision": row.environment_revision, "approval_expires_at": _iso(row.approval_expires_at),
            "created_at": _iso(row.created_at)}


def verification_dict(row: VerificationRow) -> dict:
    return {"id": row.id, "incident_id": row.incident_id, "action_id": row.action_id, "security_status": row.security_status,
            "availability_status": row.availability_status, "predicted_disruption": row.predicted_disruption,
            "actual_disruption": row.actual_disruption, "result": json.loads(row.result_json), "created_at": _iso(row.created_at)}


# ---------------------------------------------------------------------------------------------- operations
def _current_env_id(rt: Runtime | None = None) -> str:
    if rt is not None:
        return rt.settings.environment_id
    from .runtime import _runtime
    return _runtime.settings.environment_id if _runtime is not None else "fixture:local"


def record_operation(
    db,
    kind: str,
    reference: str,
    details: dict,
    status: str = "DONE",
    approved_by: str | None = None,
    *,
    environment_id: str | None = None,
) -> OperationRow:
    env_id = environment_id or _current_env_id()
    row = OperationRow(
        environment_id=env_id,
        kind=kind,
        reference=reference,
        status=status,
        approved_by=approved_by,
        details_json=json.dumps(details, default=str),
    )
    db.add(row)
    db.flush()
    return row


VERIFICATION_WINDOW_GRACE = timedelta(seconds=30)  # clock skew between this host and GCP event timestamps
# Cloud Audit Logs timestamps may be truncated/buffered slightly across delivery paths. Window starts are floored to the second
# and moved back by this bounded tolerance so a probe issued in the same second as the window opened still matches.
AUDIT_TIME_TOLERANCE = timedelta(seconds=1)


def audit_window_start(at: datetime | None = None) -> datetime:
    return (at or utcnow()).replace(microsecond=0) - AUDIT_TIME_TOLERANCE


PROBE_EVENTS = {
    "gcs_get": "storage.objects.get",
    "firestore_get": "datastore.entities.get",
    "impersonation_token_use": "datastore.entities.get",
    "cloud_run_invoke": "run.routes.invoke",
    "impersonate_sa": "iam.serviceAccounts.getAccessToken",
}


def verification_match(specs: list[dict]) -> list[dict]:
    """Exact audit match entries for the probes about to run: identity (or controlled target service account), API operation,
    target resource and, for GCS, the object key. Only those calls are labelled controlled_verification - any other
    activity by the same identities inside the window stays "observed" and is detected normally."""
    out = []
    for spec in specs:
        sess = spec.get("session")
        actor = getattr(sess, "target_service_account", None) if sess is not None else spec.get("principal")
        name = PROBE_EVENTS.get(spec.get("kind"))
        if not actor or not name:
            continue
        target = {
            "gcs_get": spec.get("resource"),
            "firestore_get": spec.get("resource"),
            "impersonation_token_use": spec.get("resource"),
            "cloud_run_invoke": "document-service",
            "impersonate_sa": spec.get("target_sa") or spec.get("resource"),
        }.get(spec["kind"])
        m = {"actor_identity": actor, "event_name": name}
        if target:
            m["target_resources"] = [target]
        obj = spec.get("object_name") or spec.get("key")
        if spec["kind"] == "gcs_get" and obj:
            m["object_key"] = obj
        if m not in out:
            out.append(m)
    return out


def open_verification_window(db, reference: str, specs: list[dict]) -> int:
    """Record a verification operation window BEFORE live probes run, so their audit records (including permission denied
    retries while IAM changes propagate) are classified controlled_verification instead of attacker activity (no false
    R06 burst). The match is exact per probe (see verification_match). The window is provisional: it is closed by
    _close_operation_window as soon as the probes finish."""
    return record_operation(db, "verification", reference, {
        "match": verification_match(specs), "window_start": audit_window_start().isoformat(),
        "window_end": (utcnow() + timedelta(minutes=30)).isoformat()}).id


def _close_operation_window(op_id: int) -> None:
    """End a verification window when its probes have finished.

    Events are matched to operations by their own Cloud Audit Log event time, so delivery delay does not matter: probes
    happen only while verification runs. Leaving the window open (it used to be 30 minutes) made the next controlled
    scenario's activity by the same lab identities look like AegisTwin's own probes, and it was never detected.
    """
    with session_scope() as db:
        row = db.get(OperationRow, op_id)
        if row is None:
            return
        details = json.loads(row.details_json)
        details["window_end"] = (utcnow() + VERIFICATION_WINDOW_GRACE).isoformat()
        row.details_json = json.dumps(details, default=str)


def exercise_boundaries(db, env_id: str | None = None) -> list[tuple]:
    """(time, id) of every recorded exercise start: controlled scenario runs and lab resets."""
    target_env = env_id or _current_env_id()
    out = []
    for row in db.scalars(select(OperationRow).where(OperationRow.environment_id == target_env, OperationRow.kind.in_(["scenario_setup", "reset"]))):
        b = json.loads(row.details_json).get("boundary")
        if b:
            out.append((b["at"], b["id"]))
    return out


def operation_contexts(db, env_id: str | None = None) -> list[dict]:
    target_env = env_id or _current_env_id()
    out = []
    rows = list(db.scalars(select(OperationRow).where(OperationRow.environment_id == target_env, OperationRow.kind.in_(
            ["scenario_setup", "remediation", "rollback", "reset", "verification"]))))
    # Scenario activation boundaries: a verification window opened BEFORE a scenario run started must never explain
    # that run's activity. Baseline verification (e.g. lab-document-user invoking the Document Service) is followed
    # within seconds by activation, and Scenario 4's attack is the very same call shape; without this clamp the
    # 30 s grace classified the attack as controlled_verification and it was never detected.
    run_starts = sorted(
        parse_time(b["at"]) for b in (json.loads(r.details_json).get("boundary") for r in rows if r.kind == "scenario_setup") if b
    )
    for row in rows:
        d = json.loads(row.details_json)
        if d.get("match"):
            end = d["window_end"]
            if row.kind == "verification":
                start_t = parse_time(d["window_start"])
                nxt = next((b for b in run_starts if b > start_t), None)
                if nxt is not None and nxt < parse_time(end):
                    end = (nxt - timedelta(microseconds=1)).isoformat()
            out.append({"kind": row.kind.replace("scenario_", ""), "window_start": d["window_start"], "window_end": end,
                        "match": d["match"], "exercise": (d.get("boundary") or {}).get("id")})
    return out


def ops_match_entries(ops: list[ChangeOp]) -> list[dict]:
    out = []
    for op in ops:
        if op.op == "set_service_account_enabled":
            names = ["google.iam.admin.v1.EnableServiceAccount" if op.enabled else "google.iam.admin.v1.DisableServiceAccount"]
            for n in names:
                out.append({"event_name": n, "target_identity": op.target})
        elif op.op in ("put_deny_policy_rule", "delete_deny_policy_rule"):
            for n in ("google.iam.v2.Policies.CreatePolicy", "google.iam.v2.Policies.UpdatePolicy", "google.iam.v2.Policies.DeletePolicy"):
                out.append({"event_name": n, "target_resources": [op.target]})
        else:
            if op.target_type == "service_account":
                names = ["google.iam.admin.v1.SetIAMPolicy", "SetIamPolicy"]
                for n in names:
                    out.append({"event_name": n, "target_identity": op.target})
            elif op.target_type == "bucket":
                for n in ("storage.setIamPolicy", "storage.buckets.setIamPolicy"):
                    out.append({"event_name": n, "target_resources": [op.target]})
            elif op.target_type == "cloud_run":
                for n in ("google.cloud.run.v2.Services.SetIamPolicy", "run.services.setIamPolicy"):
                    out.append({"event_name": n, "target_resources": [op.target]})
            else:
                out.append({"event_name": "SetIamPolicy", "target_resources": [op.target]})
    return out


# ---------------------------------------------------------------------------------------------- ingestion
def ingest_records(rt: Runtime, records: list[dict], data_source: str, received: datetime | None = None) -> dict:
    received = received or utcnow()
    stored, duplicates, out_of_scope, operator_reads = 0, 0, 0, 0
    new_times: list[datetime] = []
    with session_scope() as db:
        for rec in records:
            try:
                ev = normalize(rec, rt.lab, received, data_source)
            except (KeyError, ValueError, TypeError, AttributeError) as exc:
                log.warning("skipping malformed record: %s", exc)
                out_of_scope += 1
                continue
            if not in_scope(ev, rt.lab):
                out_of_scope += 1
                continue
            if ev.get("actor_is_operator"):
                _learn_operator_network(rt, db, ev)
            if ev.get("actor_is_operator") and ev.get("read_only") is True:
                operator_reads += 1  # AegisTwin's own discovery/verification reads: not security-relevant, not stored
                continue
            if db.scalar(select(EventRow.id).where(EventRow.environment_id == rt.settings.environment_id, EventRow.event_id == ev["event_id"])):
                duplicates += 1
                continue
            t = parse_time(ev["event_time"])
            db.add(EventRow(environment_id=rt.settings.environment_id, event_id=ev["event_id"], event_time=t, received_at=received, event_source=ev["event_source"],
                            event_name=ev["event_name"], actor_identity=ev.get("actor_identity"),
                            target_resource=", ".join(ev.get("target_resources") or []) or None, source_ip=ev.get("source_ip"),
                            outcome=ev["outcome"], normalized_data_json=json.dumps(ev, default=str), data_source=data_source))
            db.flush()
            stored += 1
            new_times.append(t)
    rt.monitor["events_ingested"] = rt.monitor.get("events_ingested", 0) + stored
    if new_times:
        rt.monitor["last_event_time"] = max(new_times).isoformat()
        rt.monitor["last_received_at"] = received.isoformat()
    rt.monitor["operator_reads_skipped"] = rt.monitor.get("operator_reads_skipped", 0) + operator_reads
    result = {"received": len(records), "stored": stored, "duplicates": duplicates, "out_of_scope": out_of_scope,
              "operator_reads_skipped": operator_reads,
              "incidents_created": [], "incidents_updated": []}
    if new_times:
        result.update(run_detection(rt, min(new_times)))
        from . import scenario_workspace  # attribution is an ingestion responsibility (lazy import: no cycle)

        result["attribution"] = scenario_workspace.on_ingest(rt)
    return result


def run_detection(rt: Runtime, since: datetime, allow_create: bool = True) -> dict:
    s = rt.settings
    env_id = s.environment_id
    lower = since - timedelta(seconds=s.incident_merge_window_seconds)
    created, updated, closed = [], [], []
    with _detection_lock, session_scope() as db:
        rows = db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.event_time >= lower).order_by(EventRow.event_time)).all()
        events = []
        for r in rows:
            ev = json.loads(r.normalized_data_json)
            if r.run_id and r.data_source == "live" and not str(r.run_id).startswith("legacy-"):
                ev["attributed_exercise"] = f"run-{r.run_id}"
            events.append(ev)
        ctx = DetectionContext(rt.lab, burst_seconds=s.correlation_window_seconds, unexpected_threshold=s.abnormal_request_threshold,
                               merge_seconds=s.incident_merge_window_seconds, operations=operation_contexts(db, env_id),
                               boundaries=exercise_boundaries(db, env_id),
                               source_cidrs_override=expected_networks(rt))
        drafts, labels = detect(events, ctx)
        for r in rows:  # persist classification labels (setup / verification / observed)
            d = json.loads(r.normalized_data_json)
            if d.get("classification") != labels.get(r.event_id):
                d["classification"] = labels.get(r.event_id)
                r.normalized_data_json = json.dumps(d, default=str)
        identities = sorted({d["affected_identity"] for d in drafts})
        from ..models import ScenarioRunRow
        # Incidents owned by an archived scenario run are frozen evidence: new drafts never update or extend them.
        frozen_runs = set(db.scalars(select(ScenarioRunRow.run_id).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.archived.is_(True))).all())
        if not allow_create:
            # Re-evaluation: untouched incidents whose evidence no current rule supports any more are closed (with reason).
            supported = {i for d in drafts for i in d["supporting_event_ids"]}
            window_ids = {r.event_id for r in rows}
            for stale in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id, IncidentRow.status == "DETECTED")).all():
                held = set(json.loads(stale.evidence_json).get("supporting_event_ids", []))
                if held and held <= window_ids and not (held & supported):
                    analysis = json.loads(stale.analysis_json or "{}")
                    analysis["closed_by_reevaluation"] = {"reason": "no longer supported by the current detection rules",
                                                          "at": utcnow().isoformat()}
                    stale.analysis_json = json.dumps(analysis, default=str)
                    transition(stale, "CLOSED")
                    closed.append(stale.id)
        existing = list(db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id, IncidentRow.affected_identity.in_(identities))
                                   .order_by(IncidentRow.id)).all()) if identities else []
        for draft in drafts:
            ids = set(draft["supporting_event_ids"])
            # All incidents for this identity that already hold part of this evidence (newest first).
            related = [(inc, set(json.loads(inc.evidence_json).get("supporting_event_ids", []))) for inc in reversed(existing)
                       if inc.affected_identity == draft["affected_identity"]]
            related = [(inc, held) for inc, held in related if ids & held]
            mutable = [(inc, held) for inc, held in related if inc.run_id not in frozen_runs]
            covered = set().union(*(held for _, held in related)) if related else set()
            if related and ids <= covered:
                # Nothing new. If rules were refined since, refresh the classification of the open incident holding it.
                owner = next((inc for inc, held in mutable if ids <= held and inc.status not in POST_EXECUTION), None)
                if owner is not None and (owner.scenario_id != draft.get("scenario_id")
                                          or json.loads(owner.evidence_json).get("classification") != draft.get("classification")):
                    _apply_draft(owner, draft)
                    owner.updated_at = utcnow()
                    updated.append(owner.id)
                continue
            open_inc = next((inc for inc, _ in mutable if inc.status not in POST_EXECUTION), None)
            if open_inc is not None:
                if open_inc.title.startswith("Follow-up: "):
                    draft = {**draft, "title": f"Follow-up: {draft['title']}"}
                _apply_draft(open_inc, draft)
                open_inc.updated_at = utcnow()
                updated.append(open_inc.id)
                continue
            if not allow_create:
                continue  # re-evaluation only refreshes existing incidents
            if related:
                held_all = set().union(*(h for _, h in related))
                new_items = [e for e in draft["evidence"] if e["event_id"] not in held_all]
                if new_items and all(e.get("authorized_actor") for e in new_items):
                    if related[0][0].run_id in frozen_runs:
                        # Late audit records of a recorded operation of an ARCHIVED run: the events are stored and
                        # attributed to that run as late evidence; they never open a new incident in a later exercise.
                        continue
                    # Late-arriving records of our OWN authorized changes (setup, remediation, rollback, reset):
                    # add them to the latest incident's audit trail instead of opening a new incident.
                    latest = related[0][0]
                    keep_title, keep_sev, keep_score = latest.title, latest.severity, latest.severity_score
                    _apply_draft(latest, draft)
                    latest.title, latest.severity, latest.severity_score = keep_title, keep_sev, keep_score
                    latest.updated_at = utcnow()
                    updated.append(latest.id)
                    continue
                # every related incident is already contained/closed and there is new suspicious evidence: one follow-up
                draft = {**draft, "title": f"Follow-up: {draft['title']}"}
            _supersede_misattributed(db, draft)
            inc = IncidentRow(environment_id=env_id, status="DETECTED", mode=rt.settings.mode, detected_at=utcnow(), analysis_json="{}", title="",
                              affected_identity=draft["affected_identity"], severity="Low", severity_score=0,
                              evidence_json="{}", mitre_json="[]")
            _apply_draft(inc, draft)
            # Arrival time of the evidence that triggered creation (later evidence must not change processing latency).
            inc.analysis_json = json.dumps({"stage_times": {"DETECTED": utcnow().isoformat()},
                                            "detection_input_received_at": draft.get("last_received_at")})
            db.add(inc)
            db.flush()
            existing.append(inc)
            created.append(inc.id)
            log.info("incident %s created: %s (%s)", inc.id, inc.title, inc.severity)
    out = {"incidents_created": created, "incidents_updated": updated}
    if not allow_create:
        out["incidents_closed"] = closed
    return out


def _learn_operator_network(rt: Runtime, db, ev: dict) -> None:
    """Auto mode: remember the public networks the authorized operator calls GCP from (persisted across restarts)."""
    import ipaddress

    if "auto" not in [c.lower() for c in rt.settings.expected_source_cidrs]:
        return
    try:
        ip = ipaddress.ip_address(ev.get("source_ip") or "")
    except ValueError:
        return  # GCP-internal caller source
    if ip.is_private or ip.is_loopback:
        return
    cidr = f"{ip}/32"
    if cidr in rt.learned_networks:
        return
    rt.learned_networks.add(cidr)
    record_operation(db, "operator_network", cidr, {"first_seen": ev.get("event_time"), "source": "operator Cloud Audit Logs"}, environment_id=rt.settings.environment_id)
    log.info("learned operator network %s", cidr)


def expected_networks(rt: Runtime) -> list[str]:
    """Configured networks plus, in auto mode, every network the authorized operator was seen using."""
    configured = [c for c in rt.settings.expected_source_cidrs if c.lower() != "auto"]
    if "auto" in [c.lower() for c in rt.settings.expected_source_cidrs]:
        if not rt.learned_networks_loaded:
            with session_scope() as db:
                rt.learned_networks |= {
                    r.reference
                    for r in db.scalars(
                        select(OperationRow).where(
                            OperationRow.environment_id == rt.settings.environment_id,
                            OperationRow.kind == "operator_network",
                        )
                    )
                }
            rt.learned_networks_loaded = True
        return sorted(set(configured) | rt.learned_networks)
    return configured


def _supersede_misattributed(db, draft: dict) -> None:
    """Out-of-order delivery: impersonated events seen before their token grant are first attributed to the target SA.

    When a later draft re-attributes ALL of an untouched (DETECTED) incident's evidence to the identity that was issued
    the session, that earlier incident is closed as superseded instead of remaining a duplicate.
    """
    ids = set(draft["supporting_event_ids"])
    session_sas = {s.get("target_service_account") or s.get("role_id") for s in draft.get("sessions", []) if s.get("target_service_account") or s.get("role_id")}
    if not session_sas:
        return
    for inc in db.scalars(select(IncidentRow).where(IncidentRow.status == "DETECTED",
                                                    IncidentRow.affected_identity.in_(sorted(session_sas)))).all():
        held = set(json.loads(inc.evidence_json).get("supporting_event_ids", []))
        if held and held <= ids:
            analysis = json.loads(inc.analysis_json or "{}")
            analysis["superseded"] = {"reason": f"evidence re-attributed to {draft['affected_identity']} after impersonation "
                                                "event arrived (out-of-order delivery)", "at": utcnow().isoformat()}
            inc.analysis_json = json.dumps(analysis, default=str)
            transition(inc, "CLOSED")


def _apply_draft(row: IncidentRow, draft: dict) -> None:
    row.title = draft["title"]
    row.scenario_id = draft.get("scenario_id")
    row.affected_identity = draft["affected_identity"]
    row.severity = draft["severity"]
    row.severity_score = draft["severity_score"]
    row.evidence_json = json.dumps(draft, default=str)
    row.mitre_json = json.dumps(draft["mitre"])


def reevaluate(rt: Runtime) -> dict:
    """Re-apply the current rules to the whole stored history (idempotent). Only refreshes the classification of
    existing open incidents; never creates incidents and never changes contained/closed ones."""
    with session_scope() as db:
        first = db.scalar(select(func.min(EventRow.event_time)).where(EventRow.environment_id == rt.settings.environment_id))
    if first is None:
        return {"incidents_created": [], "incidents_updated": []}
    return run_detection(rt, as_utc(first), allow_create=False)


# ---------------------------------------------------------------------------------------------- queries
def list_events(limit: int = 100, offset: int = 0, service: str | None = None, outcome: str | None = None,
                data_source: str | None = None) -> dict:
    env_id = _current_env_id()
    with session_scope() as db:
        q = select(EventRow).where(EventRow.environment_id == env_id)
        if service:
            q = q.where(EventRow.event_source.like(f"{service.lower()}%"))
        if outcome:
            q = q.where(EventRow.outcome == outcome)
        if data_source:
            q = q.where(EventRow.data_source == data_source)
        total = db.scalar(select(func.count()).select_from(q.subquery()))
        rows = db.scalars(q.order_by(EventRow.event_time.desc(), EventRow.id.desc()).limit(limit).offset(offset)).all()
        return {"total": total, "items": [event_dict(r) for r in rows]}


def list_incidents(severity: str | None = None, status: str | None = None) -> list[dict]:
    env_id = _current_env_id()
    with session_scope() as db:
        q = select(IncidentRow).where(IncidentRow.environment_id == env_id)
        if severity:
            q = q.where(IncidentRow.severity == severity)
        if status:
            q = q.where(IncidentRow.status == status)
        return [incident_summary(r) for r in db.scalars(q.order_by(IncidentRow.id.desc())).all()]


def get_incident(incident_id: int) -> dict:
    env_id = _current_env_id()
    with session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None or row.environment_id != env_id:
            raise not_found(f"incident {incident_id}")
        d = incident_dict(row)
        d["actions"] = [action_dict(a) for a in db.scalars(select(ActionRow).where(ActionRow.incident_id == incident_id).order_by(ActionRow.id))]
        d["verifications"] = [verification_dict(v) for v in db.scalars(select(VerificationRow).where(VerificationRow.incident_id == incident_id).order_by(VerificationRow.id))]
        return d


def observed_usage(db, rt: Runtime, days: int = 30) -> list[dict]:
    """Legitimate operations from the last `days` of events, excluding events that are themselves incident evidence.

    In-profile operations that merely fall inside a burst window (R06 context) are still legitimate usage, so only the
    evidence events - not every supporting event - are excluded.
    """
    from ..core.usage import usage_from_events

    env_id = rt.settings.environment_id
    excluded = set()
    for inc in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id)).all():
        ev = json.loads(inc.evidence_json)
        # Burst evidence (R06 and items derived from it) only anchors a window; the anchored event is not itself suspicious.
        excluded |= {e["event_id"] for e in ev.get("evidence", []) if e.get("rule") != "R06" and e.get("derived_from") != "R06"}
    rows = db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.event_time >= utcnow() - timedelta(days=days),
                                             EventRow.outcome == "success")).all()
    return usage_from_events([json.loads(r.normalized_data_json) for r in rows], rt.lab, excluded)


def run_threat_evidence(row: IncidentRow) -> list[dict]:
    """Evidence drafts of every incident of the same scenario run and affected identity (follow-ups included)."""
    evs = [json.loads(row.evidence_json or "{}")]
    if row.run_id:
        with session_scope() as db:
            for other in db.scalars(select(IncidentRow).where(IncidentRow.run_id == row.run_id, IncidentRow.id != row.id,
                                                              IncidentRow.affected_identity == row.affected_identity)
                                    .order_by(IncidentRow.id)).all():
                evs.append(json.loads(other.evidence_json or "{}"))
    return evs


def _context(row: IncidentRow, now: datetime | None = None) -> IncidentContext:
    """Effective threat context: the run's aggregated evidence for this identity (sessions, observed access)."""
    observed, sessions, seen = set(), [], set()
    for ev in run_threat_evidence(row):
        observed |= set(ev.get("observed_critical_access") or [])
        for sess in sessions_from_incident(ev):
            if sess.id not in seen:
                seen.add(sess.id)
                sessions.append(sess)
    if "document-service" in observed:
        observed |= {"sensitive-bucket", "firestore-db"}
    return IncidentContext(row.id, row.affected_identity, sessions, observed, now or utcnow())


def incident_context(incident_id: int) -> IncidentContext:
    with session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None:
            raise not_found(f"incident {incident_id}")
        return _context(row)


# ---------------------------------------------------------------------------------------------- analyze / simulate
def analyze(rt: Runtime, incident_id: int) -> dict:
    with rt.exclusive("incident_service.analyze"), session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None:
            raise not_found(f"incident {incident_id}")
        env = rt.environment(fresh=True)
        ctx = _context(row)
        result, g = analyze_environment(env, ctx)
        nodes, edges = path_elements(result)
        compromised = {ctx.affected_identity} | {f"session:{s.id}" for s in ctx.sessions}
        analysis = json.loads(row.analysis_json or "{}")
        analysis["attack"] = result
        analysis["attack_graph"] = to_cytoscape(g, nodes, edges, set(result["reachable_critical"]), compromised)
        analysis["analysis_revision"] = environment_revision(env)
        analysis["analyzed_at"] = utcnow().isoformat()
        analysis["oracle"] = _oracle(rt, env, g, ctx, result)
        row.analysis_json = json.dumps(analysis, default=str)
        _supersede_pending(db, incident_id)
        transition(row, "ANALYZED")
        return {"incident_id": incident_id, "status": row.status, "analysis": result, "graph": analysis["attack_graph"],
                "environment_revision": analysis["analysis_revision"]}


def _oracle(rt: Runtime, env, g, ctx: IncidentContext, result: dict) -> dict:
    """Independent cross-check of EVERY identity-side permission edge in the twin (Policy Troubleshooter sweep)."""
    return guardrail_sweep(rt, env, g)


def guardrail_sweep(rt: Runtime, env, g=None) -> dict:
    """Cross-check modelled identity permissions against GCP Policy Troubleshooter (supplementary oracle).

    Covers the modelled permission surface per environment revision; temporary impersonation sessions cannot be queried directly.
    """
    from ..core.permissions import authorize
    from ..core.twin import build_graph

    revision = environment_revision(env)
    cached = rt.guardrail_cache.get(revision)
    if cached is not None:
        return cached
    g = g if g is not None else build_graph(env)
    items, seen = [], set()
    for u, v, d in g.edges(data=True):
        ident = env.identity(u)
        if ident is None or d.get("type") not in ("CAN_READ", "CAN_WRITE", "CAN_INVOKE", "CAN_IMPERSONATE") or d.get("status") != "allow":
            continue
        res_name = g.nodes[v].get("resource_name") or v
        for action in d.get("permissions") or d.get("actions") or []:
            if (u, action, res_name) in seen:
                continue
            seen.add((u, action, res_name))
            mine = authorize(env, u, action, v).decision
            items.append({"principal": u, "principal_email": ident.email, "permission": action, "resource": v, "resource_name": res_name, "aegis": mine})
    try:
        out = rt.adapter.oracle_check(items) if items else {"available": True, "results": [], "agreement": None}
    except Exception as exc:  # noqa: BLE001 - the oracle is advisory; never block analysis
        return {"available": False, "reason": f"{type(exc).__name__}", "results": []}
    out["scope"] = f"{len(items)} service-account permission edge(s) in {env.project_id}"
    if out.get("available"):
        rt.guardrail_cache[revision] = out
    return out


def _supersede_pending(db, incident_id: int) -> None:
    db.execute(update(ActionRow).where(ActionRow.incident_id == incident_id, ActionRow.execution_status == "PENDING",
                                       ActionRow.approval_status == "APPROVED")
               .values(approval_status="SUPERSEDED", execution_status="CANCELLED"))


def simulate(rt: Runtime, incident_id: int) -> dict:
    with rt.exclusive("incident_service.simulate"), session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None:
            raise not_found(f"incident {incident_id}")
        if row.status not in ("ANALYZED", "SIMULATED", "APPROVED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"):
            raise conflict("not_analyzed", f"incident must be analyzed before simulation (status {row.status})")
        env = rt.environment(fresh=True)
        ctx = _context(row)  # one fixed evaluation timestamp for every strategy of this simulation
        evaluation_timestamp = ctx.now
        ctx.observed_usage = observed_usage(db, rt)
        result = run_simulation(env, ctx, rt.lab)
        ids = []
        created = utcnow()
        for s in result["strategies"]:
            sim = SimulationRow(environment_id=rt.settings.environment_id, incident_id=incident_id, environment_revision=result["environment_revision"], strategy_type=s["type"],
                                strategy_name=s["title"], risk_reduction=s["risk_reduction"],
                                disruption=s["disruption"] if s["disruption"] is not None else 0.0, score=s["score"],
                                applicable=s["applicable"], recommended=s["recommended"], result_json=json.dumps(s, default=str),
                                created_at=created)
            db.add(sim)
            db.flush()
            ids.append(sim.id)
        analysis = json.loads(row.analysis_json or "{}")
        analysis["simulation"] = {"row_ids": ids, "environment_revision": result["environment_revision"],
                                  "recommendation": result["recommendation"], "created_at": created.isoformat(),
                                  "services_before": result["services_before"],
                                  "evaluation_timestamp": evaluation_timestamp.isoformat()}
        ctx = _context(row, now=evaluation_timestamp)
        before, g = analyze_environment(env, ctx)  # same environment the strategies were computed on
        nodes, edges = path_elements(before)
        analysis["attack"] = before
        analysis["attack_graph"] = to_cytoscape(g, nodes, edges, set(before["reachable_critical"]),
                                                {ctx.affected_identity} | {f"session:{s.id}" for s in ctx.sessions})
        analysis["analysis_revision"] = result["environment_revision"]
        row.analysis_json = json.dumps(analysis, default=str)
        _supersede_pending(db, incident_id)
        transition(row, "SIMULATED")
    return get_strategies(incident_id)


def get_strategies(incident_id: int) -> dict:
    with session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None:
            raise not_found(f"incident {incident_id}")
        sim = json.loads(row.analysis_json or "{}").get("simulation")
        if not sim:
            raise not_found(f"simulation for incident {incident_id}")
        rows = [db.get(SimulationRow, i) for i in sim["row_ids"]]
        return {"incident_id": incident_id, "status": row.status, "environment_revision": sim["environment_revision"],
                "recommendation": sim["recommendation"], "created_at": sim["created_at"], "services_before": sim.get("services_before"),
                "evaluation_timestamp": sim.get("evaluation_timestamp"), "simulation_id": f"sim-{min(sim['row_ids'])}" if sim["row_ids"] else None,
                "strategies": [sim_dict(r) for r in rows if r is not None]}


# ---------------------------------------------------------------------------------------------- approval / remediation
def approve(rt: Runtime, incident_id: int, req: ApproveRequest) -> dict:
    if not req.acknowledge:
        raise bad_request("acknowledgement_required", "explicit acknowledgement of the planned changes is required")
    with rt.exclusive("incident_service.approve"), session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None or row.environment_id != rt.settings.environment_id:
            raise not_found(f"incident {incident_id}")
        if row.status not in ("SIMULATED", "APPROVED"):
            raise conflict("not_simulated", f"incident must be simulated before approval (status {row.status})")
        sim_meta = json.loads(row.analysis_json).get("simulation") or {}
        sims = [db.get(SimulationRow, i) for i in sim_meta.get("row_ids", [])]
        sim = next((s for s in sims if s and json.loads(s.result_json)["strategy_id"] == req.strategy_id), None)
        if sim is None:
            raise not_found(f"strategy {req.strategy_id} in the latest simulation")
        result = json.loads(sim.result_json)
        if not sim.applicable or result.get("simulation_only"):
            raise conflict("not_executable", "strategy is inapplicable or simulation-only and cannot be approved for execution")
        env = rt.environment(fresh=True)
        current = environment_revision(env)
        if current != sim.environment_revision:
            raise conflict("stale_simulation", "environment changed since simulation; re-run analysis and simulation",
                           {"simulated_revision": sim.environment_revision, "current_revision": current})
        ops = [ChangeOp(**o) for o in result["ops"]]
        try:
            checks = validate_ops(ops, env, rt.lab, "remediation")
        except SafetyError as exc:
            raise ServiceError(403, "safety_rejected", str(exc)) from exc
        _supersede_pending(db, incident_id)
        token = new_token()
        action = ActionRow(environment_id=rt.settings.environment_id, incident_id=incident_id, simulation_id=sim.id, approval_status="APPROVED", execution_status="PENDING",
                           planned_changes_json=json.dumps({"strategy_id": req.strategy_id, "title": result["title"],
                                                            "ops": result["ops"], "described": result["planned_changes"],
                                                            "targets": result["targets"]}, default=str),
                           approval_token=token, approved_by=req.approved_by, environment_revision=current,
                           approval_expires_at=approval_expiry(rt.settings.approval_ttl_seconds))
        db.add(action)
        db.flush()
        analysis = json.loads(row.analysis_json)
        analysis["approval"] = {"action_id": action.id, "strategy_id": req.strategy_id, "approved_by": req.approved_by,
                                "approved_at": utcnow().isoformat()}
        row.analysis_json = json.dumps(analysis, default=str)
        transition(row, "APPROVED")
        log.info("incident %s: strategy %s approved by %s (action %s)", incident_id, req.strategy_id, req.approved_by, action.id)
        return {**action_dict(action), "approval_token": token, "safety_checks": checks,
                "dry_run": rt.settings.dry_run and not rt.settings.is_fixture, "mode": rt.settings.mode}


def remediate(rt: Runtime, incident_id: int, req: RemediateRequest) -> dict:
    with rt.exclusive("incident_service.remediate"):
        with session_scope() as db:
            action = db.get(ActionRow, req.action_id)
            if action is None or action.incident_id != incident_id:
                raise not_found(f"action {req.action_id} for incident {incident_id}")
            if not tokens_match(action.approval_token, req.approval_token):
                raise ServiceError(403, "invalid_approval", "approval token does not match")
            if action.approval_status != "APPROVED":
                raise ServiceError(403, "not_approved", f"approval status is {action.approval_status}")
            expired = utcnow() > as_utc(action.approval_expires_at)
            if not expired:
                if action.execution_status != "PENDING":
                    raise conflict("duplicate_execution", f"action {action.id} already {action.execution_status}")
                incident = db.get(IncidentRow, incident_id)
                if incident.status != "APPROVED":
                    raise conflict("invalid_state", f"incident status {incident.status} does not allow execution")
                claimed = db.execute(update(ActionRow).where(ActionRow.id == action.id, ActionRow.execution_status == "PENDING")
                                     .values(execution_status="RUNNING")).rowcount
                if claimed != 1:
                    raise conflict("duplicate_execution", f"action {action.id} is already being executed")
                planned = json.loads(action.planned_changes_json)
                revision = action.environment_revision
        if expired:  # persist the expiry in its own transaction, then reject
            with session_scope() as db:
                db.get(ActionRow, req.action_id).approval_status = "EXPIRED"
            raise ServiceError(403, "approval_expired", "approval has expired; re-approve the operation")
        ops = [ChangeOp(**o) for o in planned["ops"]]
        checks = []
        status, results, snapshot_ref, error = "FAILED", [], None, None
        mutation_started = False
        try:
            if not rt.settings.is_fixture:
                checks.append(validate_project(rt.adapter))
            env = rt.environment(fresh=True)
            if environment_revision(env) != revision:
                raise conflict("stale_simulation", "environment changed after approval; re-simulate and re-approve")
            checks += validate_ops(ops, env, rt.lab, "remediation")
            snapshot_ref = write_snapshot(rt, incident_id, action_id=req.action_id, kind="remediation",
                                          snapshot=snapshot_targets(env, ops), revision=revision)
            dry = rt.settings.dry_run and not rt.settings.is_fixture
            mutation_started = not dry
            results = rt.adapter.apply_changes(ops, dry_run=dry)
            if dry:
                status = "DRY_RUN"
            elif ops and results_match_operations(ops, results):
                status = "SUCCEEDED"
            elif isinstance(results, list) and any(isinstance(r, dict) and r.get("status") == "applied" for r in results):
                status = "PARTIAL"
            else:
                status = "FAILED"
            if not dry and status != "SUCCEEDED":
                error = "Operation results are incomplete, failed, or do not match the approved plan; re-discover and verify."
        except ServiceError as exc:
            error = exc.message
            status = "ABORTED"
        except SafetyError as exc:
            error = f"safety: {exc}"
            status = "ABORTED"
        except Exception as exc:  # noqa: BLE001 - never leave the action RUNNING
            if mutation_started:
                # Some changes may have been applied before the failure: report FAILED (never success, never "no change").
                error = f"execution failed after changes may have started ({type(exc).__name__}: {exc}); re-discover and verify"
                status = "FAILED"
            else:
                error = f"{'snapshot failed' if isinstance(exc, OSError) else type(exc).__name__}: {exc}"
                status = "ABORTED"
            log.warning("incident %s action %s: %s", incident_id, req.action_id, error)
        completed = [r for r in results if isinstance(r, dict) and r.get("status") == "applied"] if isinstance(results, list) else []
        exec_result = {
            "execution_id": f"exec-{incident_id}-{req.action_id}", "incident_id": incident_id, "strategy_id": planned["strategy_id"],
            "status": status, "affected_targets": planned["targets"], "planned_changes": planned["described"],
            "completed_changes": completed, "results": results, "error": error, "snapshot_reference": snapshot_ref,
            "safety_checks": checks, "timestamp": utcnow().isoformat(),
            "mode": "fixture" if rt.settings.is_fixture else ("dry-run" if rt.settings.dry_run else "live"),
        }
        with session_scope() as db:
            action = db.get(ActionRow, req.action_id)
            action.execution_status = status
            action.execution_result_json = json.dumps(exec_result, default=str)
            action.snapshot_reference = snapshot_ref
            incident = db.get(IncidentRow, incident_id)
            if status == "SUCCEEDED":
                transition(incident, "EXECUTED")
                record_operation(db, "remediation", f"action-{action.id}", {
                    "match": ops_match_entries(ops), "window_start": (utcnow() - timedelta(minutes=1)).isoformat(),
                    "window_end": (utcnow() + timedelta(minutes=30)).isoformat()})
            elif status in ("PARTIAL", "FAILED"):
                transition(incident, "FAILED")
            elif status == "ABORTED":
                action.approval_status = "REJECTED"
        if status in ("SUCCEEDED", "PARTIAL", "FAILED"):
            try:
                rt.environment(fresh=True)
            except ServiceError:
                pass
        if status == "ABORTED":
            raise ServiceError(409, "remediation_aborted", error or "aborted", {"execution": exec_result})
        log.info("incident %s action %s execution %s", incident_id, req.action_id, status)
        return exec_result


def write_snapshot(rt: Runtime, incident_id: int, action_id: int | str, kind: str, snapshot: dict, revision: str) -> str:
    rt.settings.snapshot_dir.mkdir(parents=True, exist_ok=True)
    path = rt.settings.snapshot_dir / f"incident-{incident_id}-{kind}-{action_id}.json"
    payload = {"incident_id": incident_id, "action_id": action_id, "kind": kind, "taken_at": utcnow().isoformat(),
               "environment_revision": revision, "mode": rt.settings.mode, **snapshot}
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path.name


def read_snapshot(rt: Runtime, ref: str) -> dict:
    return json.loads((rt.settings.snapshot_dir / ref).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------------------------- verification
def verify(rt: Runtime, incident_id: int, req: VerifyRequest) -> dict:
    with rt.exclusive("incident_service.verify"):
        with session_scope() as db:
            row = db.get(IncidentRow, incident_id)
            if row is None:
                raise not_found(f"incident {incident_id}")
            q = select(ActionRow).where(ActionRow.incident_id == incident_id)
            if req.action_id:
                q = q.where(ActionRow.id == req.action_id)
            action = db.scalars(q.order_by(ActionRow.id.desc())).first()
            if action is None:
                raise conflict("no_action", "no remediation action to verify")
            if action.execution_status == "DRY_RUN":
                raise conflict("dry_run", "dry-run made no changes; verification is NOT_APPLICABLE")
            if action.execution_status not in ("SUCCEEDED", "PARTIAL", "FAILED"):
                raise conflict("not_executed", f"action execution status is {action.execution_status}")
            if row.status not in ("EXECUTED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED"):
                raise conflict("invalid_state", f"incident status {row.status} cannot be verified")
            analysis = json.loads(row.analysis_json)
            before = analysis.get("attack")
            predicted = json.loads(db.get(SimulationRow, action.simulation_id).result_json)
            ctx = _context(row)
            action_id = action.id
            # Provisional window (probe runtime is unknown up front); closed below as soon as the probes finish.
            from ..core.verification import dangerous_probes, service_probes

            verification_op_id = open_verification_window(db, f"incident-{incident_id}",
                                                          dangerous_probes(before or {}, ctx) + service_probes())
        try:
            env_after = rt.environment(fresh=True)
            retries = 0 if rt.settings.is_fixture else rt.settings.verification_retries
            backoff = 0 if rt.settings.is_fixture else rt.settings.verification_backoff_seconds
            result = run_verification(rt.adapter, env_after, ctx, before, predicted, retries, backoff, rt.settings.mode)
        finally:
            _close_operation_window(verification_op_id)
        result["strategy"] = predicted["title"]
        result["complete_containment_predicted"] = predicted.get("complete_containment")
        with session_scope() as db:
            vrow = VerificationRow(environment_id=rt.settings.environment_id, incident_id=incident_id, action_id=action_id, security_status=result["security_objective"],
                                   availability_status=result["availability_status"], predicted_disruption=result["predicted_disruption"],
                                   actual_disruption=result["actual_disruption"], result_json=json.dumps(result, default=str))
            db.add(vrow)
            db.flush()
            row = db.get(IncidentRow, incident_id)
            analysis = json.loads(row.analysis_json)
            analysis.setdefault("feedback", []).append({"verification_id": vrow.id, "security": result["security_objective"],
                                                        "prediction_matched": result["prediction_matched"], "at": utcnow().isoformat()})
            row.analysis_json = json.dumps(analysis, default=str)
            sec = result["security_objective"]
            target = None
            if sec == "PASS":
                target = "VERIFIED"
            elif sec == "FAIL":
                target = "PARTIALLY_CONTAINED" if not predicted.get("complete_containment") else "FAILED"
            if target and target in TRANSITIONS.get(row.status, set()):
                transition(row, target)
            out = verification_dict(vrow)
            out["incident_status"] = row.status
            return out


# ---------------------------------------------------------------------------------------------- rollback
def preview_only_guard(req) -> bool:
    return bool(getattr(req, "preview_only", False))


def rollback(rt: Runtime, incident_id: int, req: RollbackRequest, ownership: dict | None = None) -> dict:
    """ownership (scenario rollback through the LabController): {"owner_kind", "owner_id", "fencing_token", "run_id"};
    when given, the external rollback mutation is journalled as a write-ahead OperationIntent under that ownership."""
    with rt.exclusive("incident_service.rollback"):
        with session_scope() as db:
            action = db.get(ActionRow, req.action_id)
            if action is None or action.incident_id != incident_id:
                raise not_found(f"action {req.action_id} for incident {incident_id}")
            if action.execution_status not in ("SUCCEEDED", "PARTIAL") or not action.snapshot_reference:
                raise conflict("not_rollbackable", f"action status {action.execution_status} has nothing to roll back")
            snap_ref = action.snapshot_reference
        snapshot = read_snapshot(rt, snap_ref)
        ops = inverse_ops(snapshot)
        env = rt.environment(fresh=True)
        revision = environment_revision(env)
        warnings = []
        for p in snapshot.get("iam_policies", []):
            ttype, target = p.get("target_type"), p.get("target")
            if ttype == "service_account":
                approved = approved_sa_bindings(rt.lab, target)
            elif ttype == "project":
                approved = approved_project_bindings(rt.lab)
            else:
                approved = approved_resource_bindings(rt.lab, target)
            cur_norm = {(b["role"], tuple(sorted(b.get("members") or []))) for b in p.get("bindings", [])}
            app_norm = {(b.role, tuple(sorted(b.members))) for b in approved}
            if cur_norm != app_norm:
                warnings.append(f"WARNING: rollback restores non-approved IAM bindings on {ttype} '{target}' - "
                                "this re-introduces the vulnerable scenario configuration.")
        for sa in snapshot.get("service_accounts", []):
            if not sa.get("disabled"):
                warnings.append(f"WARNING: rollback re-enables service account '{sa['target']}'; any unexpired temporary "
                                "credentials issued for it may regain access.")
        for dp in snapshot.get("deny_policies", []):
            if dp.get("deny_policy") is None:
                warnings.append(f"WARNING: rollback removes application deny policy '{dp.get('name')}'.")
        preview = {"incident_id": incident_id, "action_id": req.action_id, "operations": [describe_op(o, env) for o in ops],
                   "warnings": warnings, "environment_revision": revision}
        if req.preview_only or not req.operation_token:
            with session_scope() as db:
                token = new_token()
                record_operation(db, "rollback_preview", f"action-{req.action_id}", {
                    "token": token, "revision": revision, "expires_at": approval_expiry(rt.settings.approval_ttl_seconds).isoformat(),
                    "ops": [o.model_dump(mode="json") for o in ops]}, status="PENDING")
            return {**preview, "operation_token": token, "requires_approval": True}
        if not req.acknowledge or not req.approved_by:
            raise bad_request("acknowledgement_required", "approved_by and acknowledge are required to execute a rollback")
        with session_scope() as db:
            op_row = _consume_operation(db, "rollback_preview", f"action-{req.action_id}", req.operation_token, revision)
            op_row.approved_by = req.approved_by
        try:
            if not rt.settings.is_fixture:
                validate_project(rt.adapter)
            validate_ops(ops, env, rt.lab, "rollback", snapshot.get("iam_policies", []))
        except SafetyError as exc:
            raise ServiceError(403, "safety_rejected", str(exc)) from exc
        dry = rt.settings.dry_run and not rt.settings.is_fixture
        intent_id = None
        if ownership is not None and not preview_only_guard(req):
            from . import containment_scope, lab_controller
            intent_id = lab_controller.begin_operation_intent(
                rt.settings.environment_id, ownership["owner_kind"], ownership["owner_id"], ownership.get("run_id"),
                ownership["fencing_token"], containment_scope.operation_digest(ops), 0,
                {"rollback_of_action": req.action_id, "ops": [o.model_dump(mode="json") for o in ops]},
            )
        try:
            results = rt.adapter.apply_changes(ops, dry_run=dry)
        except Exception as exc:  # noqa: BLE001 - outcome unknown: never retried automatically
            if intent_id:
                from . import lab_controller
                lab_controller.finish_operation_intent(intent_id, "UNCERTAIN", {"error": str(exc)[:300]})
            raise
        ok = results_match_operations(ops, results, "dry_run" if dry else "applied")
        if intent_id:
            from . import lab_controller
            lab_controller.finish_operation_intent(intent_id, "APPLIED" if ok else "FAILED", {"results": results})
        with session_scope() as db:
            record_operation(db, "rollback", f"action-{req.action_id}", {
                "results": results, "match": ops_match_entries(ops), "window_start": (utcnow() - timedelta(minutes=1)).isoformat(),
                "window_end": (utcnow() + timedelta(minutes=30)).isoformat()}, approved_by=req.approved_by)
            if ok and not dry:
                action = db.get(ActionRow, req.action_id)
                action.execution_status = "ROLLED_BACK"
                row = db.get(IncidentRow, incident_id)
                if "ROLLED_BACK" in TRANSITIONS.get(row.status, set()):
                    transition(row, "ROLLED_BACK")
        if not dry:
            rt.environment(fresh=True)
        return {**preview, "status": "DRY_RUN" if dry else ("SUCCEEDED" if ok else "PARTIAL"), "results": results}


def _consume_operation(db, kind: str, reference: str, token: str, revision: str) -> OperationRow:
    env_id = _current_env_id()
    rows = db.scalars(select(OperationRow).where(OperationRow.environment_id == env_id, OperationRow.kind == kind,
                                                 OperationRow.reference == reference, OperationRow.status == "PENDING")
                      .order_by(OperationRow.id.desc())).all()
    for r in rows:
        d = json.loads(r.details_json)
        if tokens_match(d.get("token"), token):
            if utcnow() > parse_time(d["expires_at"]):
                r.status = "EXPIRED"
                raise ServiceError(403, "approval_expired", "operation preview expired; preview again")
            if d.get("revision") != revision:
                r.status = "STALE"
                raise conflict("stale_preview", "environment changed since preview; preview again")
            r.status = "APPROVED"
            return r
    raise ServiceError(403, "invalid_approval", "operation token not found or already used")


def close(rt: Runtime, incident_id: int) -> dict:
    with session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None or row.environment_id != rt.settings.environment_id:
            raise not_found(f"incident {incident_id}")
        transition(row, "CLOSED")
        return incident_summary(row)


# ---------------------------------------------------------------------------------------------- analyst feedback
def record_feedback(incident_id: int, req: FeedbackRequest) -> dict:
    """Feedback stage of the TI lifecycle: analyst disposition, stored with the incident (latest wins, history kept)."""
    env_id = _current_env_id()
    with session_scope() as db:
        row = db.get(IncidentRow, incident_id)
        if row is None or row.environment_id != env_id:
            raise not_found(f"incident {incident_id}")
        analysis = json.loads(row.analysis_json or "{}")
        entry = {"disposition": req.disposition, "analyst": req.analyst, "notes": req.notes, "at": utcnow().isoformat()}
        analysis.setdefault("analyst_feedback", []).append(entry)
        row.analysis_json = json.dumps(analysis, default=str)
        row.updated_at = utcnow()
        return {"incident_id": incident_id, **entry}


def rule_suggestions() -> dict:
    """Documented rule-refinement candidates derived from incidents analysts marked benign or false positive.

    Nothing is applied automatically: an operator reviews and edits data/expected_behavior.json.
    """
    ops: dict[tuple, dict] = {}
    sources: dict[tuple, dict] = {}
    env_id = _current_env_id()
    with session_scope() as db:
        for row in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id)).all():
            fb = (json.loads(row.analysis_json or "{}").get("analyst_feedback") or [None])[-1]
            if not fb or fb["disposition"] == "true_positive":
                continue
            ev = json.loads(row.evidence_json)
            timeline = {t["event_id"]: t for t in ev.get("timeline", [])}
            for e in ev.get("evidence", []):
                if e["rule"] != "R01":
                    continue
                t = timeline.get(e["event_id"]) or {}
                if "unexpected_source" in e.get("indicators", []):
                    src = e["description"].split(" operated from ")[-1].split(",")[0] if " operated from " in e["description"] else None
                    if src:
                        k = (e["root"], src)
                        s = sources.setdefault(k, {"identity": e["root"], "add_expected_source_cidr": f"{src}/32",
                                                   "incidents": set(), "dispositions": set()})
                        s["incidents"].add(row.id)
                        s["dispositions"].add(fb["disposition"])
                elif e["category"] == "unexpected_identity_behavior" and t.get("event_name"):
                    k = (t.get("actor"), t.get("service"), t.get("event_name"), tuple(t.get("targets") or []))
                    s = ops.setdefault(k, {"identity": t.get("actor"), "service": t.get("service"), "event_name": t.get("event_name"),
                                           "resources": list(t.get("targets") or []), "incidents": set(), "dispositions": set()})
                    s["incidents"].add(row.id)
                    s["dispositions"].add(fb["disposition"])
    fix = lambda d: {**d, "incidents": sorted(d["incidents"]), "dispositions": sorted(d["dispositions"])}  # noqa: E731
    return {"expected_operation_candidates": [fix(v) for v in ops.values()],
            "expected_source_candidates": [fix(v) for v in sources.values()],
            "rate_thresholds": rate_threshold_suggestions(),
            "note": "Candidates only. Review them, then edit data/expected_behavior.json (version-controlled) and restart the backend."}


# ---------------------------------------------------------------------------------------------- reports & metrics
def incident_report(rt: Runtime, incident_id: int) -> dict:
    inc = get_incident(incident_id)
    sims, rec = [], None
    try:
        st = get_strategies(incident_id)
        sims, rec = st["strategies"], st["recommendation"]
    except ServiceError:
        pass
    return reporting.build_report(rt.settings.app_name, inc, sims, rec, inc["actions"], inc["verifications"])


def metrics(rt: Runtime) -> dict:
    now = utcnow()
    env_id = rt.settings.environment_id
    with session_scope() as db:
        incidents = db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id)).all()
        events_total = db.scalar(select(func.count(EventRow.id)).where(EventRow.environment_id == env_id))
        recent = db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.received_at >= now - timedelta(hours=1))).all()
        actions = db.scalars(select(ActionRow).where(ActionRow.environment_id == env_id).order_by(ActionRow.id.desc()).limit(10)).all()
        verifs = db.scalars(select(VerificationRow).where(VerificationRow.environment_id == env_id)).all()
        by_sev = {s: 0 for s in ("High", "Medium", "Low")}
        by_status: dict[str, int] = {}
        det_lat, dec_lat, proc_lat = [], [], []
        labelled = {"true_positive": 0, "benign_true_positive": 0, "false_positive": 0}
        for inc in incidents:
            by_sev[inc.severity] = by_sev.get(inc.severity, 0) + 1
            by_status[inc.status] = by_status.get(inc.status, 0) + 1
            ev = json.loads(inc.evidence_json)
            st = json.loads(inc.analysis_json or "{}").get("stage_times", {})
            if ev.get("first_evidence_at"):
                det_lat.append((as_utc(inc.detected_at) - parse_time(ev["first_evidence_at"])).total_seconds())
            received = json.loads(inc.analysis_json or "{}").get("detection_input_received_at")
            if received and st.get("DETECTED"):
                proc_lat.append((parse_time(st["DETECTED"]) - parse_time(received)).total_seconds() * 1000)
            fb = (json.loads(inc.analysis_json or "{}").get("analyst_feedback") or [None])[-1]
            if fb:
                labelled[fb["disposition"]] += 1
            if st.get("APPROVED"):
                dec_lat.append((parse_time(st["APPROVED"]) - as_utc(inc.detected_at)).total_seconds())
        buckets: dict[str, dict] = {}
        for e in recent:
            minute = as_utc(e.received_at).replace(second=0, microsecond=0)
            k = minute.isoformat()
            b = buckets.setdefault(k, {"bucket": k, "minute": minute.strftime("%H:%M"), "success": 0, "denied": 0, "failure": 0})
            b[e.outcome] = b.get(e.outcome, 0) + 1
        env = rt._env
        recent_actions = []
        for a in actions:
            planned = json.loads(a.planned_changes_json)
            recent_actions.append({"id": a.id, "incident_id": a.incident_id, "strategy": planned.get("title"),
                                   "approval_status": a.approval_status, "execution_status": a.execution_status,
                                   "approved_by": a.approved_by, "created_at": _iso(a.created_at)})
        eval_path = rt.settings.report_dir / "evaluation" / "evaluation_results.json"
        return {
            "identities": len(env.identities) if env else None,
            "resources": len(env.resources) if env else None,
            "critical_assets": len([r for r in env.resources if r.critical]) if env else None,
            "events_total": events_total,
            "incidents_total": len(incidents),
            # Active = not yet contained. VERIFIED (contained) and CLOSED are done; ROLLED_BACK re-opened the exposure.
            "active_incidents": len([i for i in incidents if i.status not in ("CLOSED", "VERIFIED")]),
            "open_unremediated": len([i for i in incidents if i.status in ("DETECTED", "ANALYZED", "SIMULATED", "APPROVED")]),
            "severity_distribution": [{"severity": k, "count": v} for k, v in by_sev.items()],
            "status_distribution": [{"status": k, "count": v} for k, v in sorted(by_status.items())],
            "event_activity": sorted(buckets.values(), key=lambda b: b["bucket"]),
            "avg_detection_latency_seconds": round(sum(det_lat) / len(det_lat), 1) if det_lat else None,
            "avg_decision_latency_seconds": round(sum(dec_lat) / len(dec_lat), 1) if dec_lat else None,
            "avg_processing_latency_ms": round(sum(proc_lat) / len(proc_lat), 1) if proc_lat else None,
            "delivery_delay_seconds": _delivery_delays(recent),
            "analyst_feedback": {**labelled, "reviewed": sum(labelled.values()),
                                 "precision": round((labelled["true_positive"] + labelled["benign_true_positive"]) / sum(labelled.values()), 3)
                                 if sum(labelled.values()) else None},
            "recent_actions": recent_actions,
            "verifications": {"total": len(verifs), "security_pass": len([v for v in verifs if v.security_status == "PASS"]),
                              "security_fail": len([v for v in verifs if v.security_status == "FAIL"]),
                              "security_unknown": len([v for v in verifs if v.security_status == "UNKNOWN"])},
            "evaluation": json.loads(eval_path.read_text(encoding="utf-8")) if eval_path.exists() else None,
            "latency_note": "Processing latency (event received -> incident created) is measured in every mode. Detection latency and "
                            "delivery delay use event timestamps: in fixture mode replays rebase them, so those are not GCP measurements.",
        }


def _delivery_delays(rows) -> dict:
    """Average event delivery delay (received - event time) per data source, from stored events."""
    out: dict[str, list[float]] = {}
    for e in rows:
        out.setdefault(e.data_source, []).append((as_utc(e.received_at) - as_utc(e.event_time)).total_seconds())
    return {k: round(sum(v) / len(v), 1) for k, v in out.items()}


def rate_threshold_suggestions(days: int = 30) -> list[dict]:
    """Data-driven R06 tuning: per identity, the busiest sliding window of NON-incident activity vs the configured limit.

    Suggests raising a limit that legitimate activity already exceeds (would cause false positives) and tightening one
    far above anything observed (would delay detection). Requires enough history to be meaningful; nothing is applied.
    """
    from ..core.lab_model import knowledge

    window = timedelta(seconds=get_runtime_settings().correlation_window_seconds)
    expected = knowledge("expected_behavior.json")["identities"]
    env_id = _current_env_id()
    with session_scope() as db:
        excluded = set()
        for inc in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id)).all():
            excluded |= set(json.loads(inc.evidence_json).get("supporting_event_ids", []))
        rows = db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.event_time >= utcnow() - timedelta(days=days))
                          .order_by(EventRow.event_time)).all()
        times: dict[str, list[datetime]] = {}
        for r in rows:
            if r.event_id in excluded or r.actor_identity not in expected:
                continue
            times.setdefault(r.actor_identity, []).append(as_utc(r.event_time))
    out = []
    for ident, prof in expected.items():
        limit = prof.get("max_operations_per_window")
        ts = times.get(ident, [])
        if limit is None or prof.get("service_role"):
            continue
        peak, j = 0, 0
        for i in range(len(ts)):
            while ts[i] - ts[j] > window:
                j += 1
            peak = max(peak, i - j + 1)
        if len(ts) < 20:
            advice, suggested = "insufficient history (fewer than 20 legitimate operations)", None
        elif peak > limit:
            suggested = peak + 1
            advice = "legitimate activity already exceeds the limit: raise it or investigate the workload"
        elif peak * 3 < limit:
            suggested = max(peak * 2, 2)
            advice = "limit is far above observed legitimate activity: consider tightening"
        else:
            advice, suggested = "limit is consistent with observed legitimate activity", None
        out.append({"identity": ident, "current_limit": limit, "observed_peak_per_window": peak, "legitimate_operations": len(ts),
                    "suggested_limit": suggested, "advice": advice})
    return out


def get_runtime_settings():
    from .runtime import get_runtime

    return get_runtime().settings
