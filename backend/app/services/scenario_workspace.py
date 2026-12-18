"""Scenario workspace: the only user-facing workflow. One canonical scenario run is active at a time.

Incidents, simulations, actions and verifications remain internal rows (audit trail); every one created on behalf of a
run is stamped with its ``scenario_id`` and ``run_id``. The legacy incident engine (incident_service) does the actual
analysis/simulation/remediation work - this module never duplicates it, it scopes, guards and snapshots it.
"""
from __future__ import annotations

import hashlib
import json
import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, update

from ..core.attack_analysis import path_elements
from ..core.changes import apply_ops, describe_op, environment_revision, results_match_operations
from ..core.dependencies import evaluate_services
from ..core.graph_diff import diff_overlay, graph_diff
from ..core.lab_model import as_utc, utcnow
from ..core.safety import SafetyError, validate_ops
from ..core.scenario_registry import CANONICAL_IDS, get_registry
from ..core.simulator import IncidentContext, analyze_environment
from ..core.threat_intelligence import sessions_from_incident
from ..core.twin import build_graph, to_cytoscape
from ..database import session_scope
from ..errors import ServiceError, bad_request, conflict, not_found
from ..models import (ActionRow, EventRow, IncidentRow, OperationRow, ScenarioRunRow, ScenarioSnapshotRow, SimulationRow,
                      VerificationRow)
from ..schemas import ApproveRequest, ChangeOp, RemediateRequest, RollbackRequest, ScenarioRunRequest, VerifyRequest
from . import incident_service as inc
from . import scenario_service
from .runtime import Runtime

log = logging.getLogger("aegistwin.workspace")

STAGES = ("baseline", "attack", "predicted", "actual", "rolled_back", "reset")
STATES = ("READY", "SETTING_UP", "WAITING_FOR_EVIDENCE", "DETECTED", "ANALYZED", "SIMULATED", "APPROVED", "REMEDIATING",
          "REMEDIATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "RESET")
_REWORK = {"ANALYZED", "SIMULATED", "RESET"}
TRANSITIONS = {
    "SETTING_UP": {"WAITING_FOR_EVIDENCE", "DETECTED", "FAILED", "RESET"},
    "WAITING_FOR_EVIDENCE": {"DETECTED", "RESET"},
    "DETECTED": {"ANALYZED", "RESET"},
    "ANALYZED": {"ANALYZED", "SIMULATED", "RESET"},
    "SIMULATED": _REWORK | {"APPROVED"},
    "APPROVED": _REWORK | {"APPROVED", "REMEDIATING"},
    "REMEDIATING": {"REMEDIATED", "FAILED", "APPROVED", "SIMULATED", "RESET"},
    "REMEDIATED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "RESET"},
    "VERIFIED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "RESET"},
    "PARTIALLY_CONTAINED": _REWORK | {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"},
    "FAILED": _REWORK | {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"},
    "ROLLED_BACK": _REWORK,
    "RESET": set(),
}
SIMULATION_ONLY = {"STOP_APPLICATION_CLIENTS", "stop-application-clients"}
SETUP_LABELS = {"controlled_setup", "setup"}
MAX_ATTRIBUTION_PASSES = 4


# ------------------------------------------------------------------------------------------------- helpers
def _registry(rt: Runtime):
    return get_registry(rt.settings.fixture_dir)


def _scenario(rt: Runtime, scenario_id: str) -> dict:
    sc = _registry(rt).get(scenario_id)
    if sc is None:
        raise not_found(f"scenario {scenario_id}")
    return sc


def _details(row: ScenarioRunRow) -> dict:
    return json.loads(row.details_json or "{}")


def _set_details(row: ScenarioRunRow, d: dict) -> None:
    row.details_json = json.dumps(d, default=str)
    row.updated_at = utcnow()


def _move(row: ScenarioRunRow, new: str) -> None:
    if new not in TRANSITIONS.get(row.status, set()):
        raise conflict("invalid_transition", f"scenario run cannot move from {row.status} to {new}")
    d = _details(row)
    d.setdefault("stage_times", {})[new] = utcnow().isoformat()
    _set_details(row, d)
    row.status = new


def _digest(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _split_evidence(evs: list[dict]) -> tuple[set[str], list[dict], set[str], list[dict]]:
    """(material ids, material items, audit-only ids, audit items).

    Audit evidence = records of AegisTwin's own recorded operations (controlled setup, remediation, rollback, reset,
    verification), flagged authorized_actor by detection. Their late arrival (e.g. global IAM events delivered minutes
    later through Cloud Logging) documents a change the environment revision already reflects; it is kept in
    the evidence history but does not change the material threat context. Everything else - including policy changes
    by anyone who is not a recorded operation - is material."""
    material_items = [e for ev in evs for e in ev.get("evidence", []) if not e.get("authorized_actor")]
    audit_items = [e for ev in evs for e in ev.get("evidence", []) if e.get("authorized_actor")]
    all_ids = {i for ev in evs for i in ev.get("supporting_event_ids", [])}
    audit_only = {e["event_id"] for e in audit_items} - {e["event_id"] for e in material_items}
    return all_ids - audit_only, material_items, audit_only, audit_items


def evidence_revision(incident: IncidentRow | None) -> str | None:
    """MATERIAL evidence revision of the run's effective threat context for the affected identity (what a simulation and
    approval depend on). Late audit records of recorded, authorized operations do not change it."""
    if incident is None:
        return None
    ids, items, _, _ = _split_evidence(inc.run_threat_evidence(incident))
    return _digest({"identity": incident.affected_identity, "ids": sorted(ids),
                    "evidence": sorted(json.dumps(e, sort_keys=True, default=str) for e in items)})


def audit_evidence_revision(incident: IncidentRow | None) -> str | None:
    """Revision of the complete evidence history (material + audit). Informational: it changes when late audit records
    arrive, without invalidating simulations or approvals."""
    if incident is None:
        return None
    evs = inc.run_threat_evidence(incident)
    ids = sorted({i for ev in evs for i in ev.get("supporting_event_ids", [])})
    items = sorted((json.dumps(e, sort_keys=True, default=str) for ev in evs for e in ev.get("evidence", [])))
    return _digest({"identity": incident.affected_identity, "ids": ids, "evidence": items})


def session_context(incident: IncidentRow | None, now=None) -> list[dict]:
    """Known controlled role sessions of the threat context (ids and validity only; never credentials)."""
    if incident is None:
        return []
    now = now or utcnow()
    ctx = inc._context(incident, now)
    return sorted(({"session": s.id, "target_service_account": s.target_service_account, "issued_to": s.source_identity,
                    "expires_at": s.expires_at.isoformat() if s.expires_at else None, "active": s.active_at(now)}
                   for s in ctx.sessions), key=lambda x: x["session"])


def threat_context_revision(incident: IncidentRow | None) -> str | None:
    if incident is None:
        return None
    return _digest({"evidence": evidence_revision(incident), "identity": incident.affected_identity,
                    "sessions": [(s["session"], s["target_service_account"], s["expires_at"]) for s in session_context(incident)]})


def dependency_revision(env) -> str:
    return _digest([s.model_dump(mode="json") for s in sorted(env.services, key=lambda x: x.id)] + [env.services_running])


def run_dict(row: ScenarioRunRow) -> dict:
    d = _details(row)
    return {"run_id": row.run_id, "scenario_id": row.scenario_id, "workflow_id": row.workflow_id,
            "environment_id": row.environment_id, "status": row.status, "active": row.active,
            "archived": row.archived, "mode": row.mode, "incident_id": row.incident_id, "simulation_id": row.simulation_id,
            "baseline_revision": row.baseline_revision, "outcome_status": outcome_status(row),
            "recovery_required": bool(row.recovery_required or (d.get("recovery") or {}).get("required")),
            "created_at": inc._iso(row.created_at), "updated_at": inc._iso(row.updated_at),
            "stage_times": d.get("stage_times", {}), "related_incident_ids": d.get("related_incident_ids", []),
            "notes": d.get("notes", [])}


def _env_id(rt: Runtime | None = None) -> str:
    if rt is not None:
        return rt.settings.environment_id
    from .runtime import _runtime
    return _runtime.settings.environment_id if _runtime is not None else "fixture:local"


def _active_row(db, env_id: str | None = None) -> ScenarioRunRow | None:
    target = env_id or _env_id()
    return db.scalars(
        select(ScenarioRunRow)
        .where(ScenarioRunRow.environment_id == target, ScenarioRunRow.active.is_(True))
        .order_by(ScenarioRunRow.id.desc())
    ).first()


def _active_for(db, scenario_id: str, env_id: str | None = None) -> ScenarioRunRow | None:
    """The scenario's active run (the one configured in the shared lab), if any."""
    target = env_id or _env_id()
    return db.scalars(
        select(ScenarioRunRow)
        .where(ScenarioRunRow.environment_id == target, ScenarioRunRow.scenario_id == scenario_id, ScenarioRunRow.active.is_(True))
        .order_by(ScenarioRunRow.id.desc())
    ).first()


def _latest_for(db, scenario_id: str, env_id: str | None = None) -> ScenarioRunRow | None:
    target = env_id or _env_id()
    return db.scalars(
        select(ScenarioRunRow)
        .where(ScenarioRunRow.environment_id == target, ScenarioRunRow.scenario_id == scenario_id)
        .order_by(ScenarioRunRow.id.desc())
    ).first()


def _explicit_run(db, scenario_id: str, run_id: str, env_id: str | None = None) -> ScenarioRunRow | None:
    target = env_id or _env_id()
    return db.scalars(
        select(ScenarioRunRow)
        .where(ScenarioRunRow.environment_id == target, ScenarioRunRow.scenario_id == scenario_id, ScenarioRunRow.run_id == run_id)
    ).first()


def _resolve_read(db, scenario_id: str, run_id: str | None = None, env_id: str | None = None) -> ScenarioRunRow | None:
    """Reads: explicit run (historical browsing), else only the active run (Bug 1: never fall back to archived)."""
    target = env_id or _env_id()
    if run_id:
        row = _explicit_run(db, scenario_id, run_id, target)
        if row is None:
            raise not_found(f"run {run_id} of scenario {scenario_id}")
        return row
    return _active_for(db, scenario_id, target)


def _run_row(db, scenario_id: str, run_id: str | None = None, env_id: str | None = None) -> ScenarioRunRow | None:
    """Mutation-side lookup: explicit run or the active run only."""
    target = env_id or _env_id()
    return _explicit_run(db, scenario_id, run_id, target) if run_id else _active_for(db, scenario_id, target)


def _require_active(db, scenario_id: str, run_id: str | None = None, env_id: str | None = None) -> ScenarioRunRow:
    target = env_id or _env_id()
    row = _active_for(db, scenario_id, target)
    if row is None:
        raise conflict("scenario_not_active", f"scenario {scenario_id} has no active run; run it first")
    if run_id and row.run_id != run_id:
        raise conflict("run_not_active", f"run {run_id} is not the active run of {scenario_id} (active: {row.run_id})")
    return row


def _analysis_digest(result: dict | None) -> dict | None:
    """The analysis facts a snapshot carries so graph, paths, inspector and metrics come from one source."""
    if not result:
        return None
    return {k: result.get(k) for k in ("start_nodes", "paths", "reachable_critical", "unknown_critical", "critical_evidence",
                                       "reachable_identities", "reachable_buckets", "reachable_databases", "reachable_services",
                                       "reachable_resources", "summary")}


def _snapshot(db, row: ScenarioRunRow, stage: str, graph: dict, revision: str | None, **extra) -> int:
    incident = extra.pop("incident", None)
    if incident is None and row.incident_id:
        incident = db.get(IncidentRow, row.incident_id)
    services = [{"id": n["data"]["id"], "label": n["data"].get("label"), "status": n["data"].get("status")}
                for n in graph.get("nodes", []) if n["data"].get("type") in ("APPLICATION_SERVICE", "BUSINESS_SERVICE")]
    env_obj = extra.pop("env", None)
    if "discovery_complete" not in extra:
        # Topology completeness only: advisories (e.g. unreadable member-account SCPs) and policy-modelling warnings
        # are recorded separately as authorization uncertainty - never hidden, never treated as missing resources.
        extra["discovery_complete"] = bool(getattr(env_obj, "discovery_complete", True)) if env_obj is not None else True
    if env_obj is not None:
        extra.setdefault("guardrail_visibility", getattr(env_obj, "guardrail_visibility", "complete"))
        uncertainty = env_obj.authorization_uncertainty() if hasattr(env_obj, "authorization_uncertainty") else list(env_obj.warnings)
        if uncertainty:
            extra.setdefault("authorization_uncertainty", uncertainty[:10])
        if env_obj.warnings:
            extra.setdefault("discovery_warnings", list(env_obj.warnings)[:10])
        if getattr(env_obj, "advisories", None):
            extra.setdefault("discovery_advisories", list(env_obj.advisories)[:10])
    snap = ScenarioSnapshotRow(environment_id=getattr(row, "environment_id", _env_id()),
                               workflow_id=getattr(row, "workflow_id", None),
                               run_id=row.run_id, scenario_id=row.scenario_id, stage=stage, environment_revision=revision,
                               simulation_id=extra.pop("simulation_id", None), strategy_id=extra.pop("strategy_id", None),
                               evidence_revision=evidence_revision(incident), threat_context_revision=threat_context_revision(incident),
                               source_type=extra.pop("source_type", "fixture" if row.mode == "fixture" else "firebase"),
                               graph_json=json.dumps(graph, default=str),
                               details_json=json.dumps({**extra, "services": services}, default=str))
    db.add(snap)
    db.flush()
    return snap.id


def _latest_snapshot(db, run_id: str, stage: str) -> ScenarioSnapshotRow | None:
    return db.scalars(select(ScenarioSnapshotRow).where(ScenarioSnapshotRow.run_id == run_id, ScenarioSnapshotRow.stage == stage)
                      .order_by(ScenarioSnapshotRow.id.desc())).first()


def _ctx_for(sc: dict, incident: IncidentRow | None, now=None) -> IncidentContext:
    if incident is not None:
        return inc._context(incident, now)
    return IncidentContext(0, sc["affected_identity"], [], set(), now or utcnow())


def _attack_graph(env, ctx: IncidentContext) -> tuple[dict, dict]:
    result, g = analyze_environment(env, ctx)
    nodes, edges = path_elements(result)
    graph = to_cytoscape(g, nodes, edges, set(result["reachable_critical"]),
                         {ctx.affected_identity} | {f"session:{s.id}" for s in ctx.sessions})
    return graph, result


def baseline_environment(rt: Runtime, env=None):
    """The approved baseline, derived deterministically: current configuration with the allowlisted reset applied."""
    from .lab_reset import reset_ops

    env = env or rt.environment()
    return apply_ops(env, reset_ops(env, rt.lab, True))


def _stamp(db, model, ids, row: ScenarioRunRow) -> None:
    ids = [i for i in ids if i is not None]
    if ids:
        db.execute(update(model).where(model.id.in_(ids)).values(
            environment_id=row.environment_id, scenario_id=row.scenario_id, run_id=row.run_id
        ))


# ------------------------------------------------------------------------------------------------- evidence attribution
def _run_identities(db, row: ScenarioRunRow, sc: dict | None) -> set[str]:
    """Identities whose live activity can be attributed to this run: the scenario's affected identity and the roles
    of controlled sessions it was issued (never every event that happened while the run was active)."""
    ids = {sc["affected_identity"]} if sc else set()
    for incident in db.scalars(select(IncidentRow).where(IncidentRow.run_id == row.run_id)).all():
        ids.add(incident.affected_identity)
        for sess in sessions_from_incident(json.loads(incident.evidence_json or "{}")):
            ids.add(sess.target_service_account)
    return ids


def _scenario_scope(sc: dict | None) -> set[str]:
    """Lab resources/identities a scenario's activity concerns (targets, setup targets, activity resources)."""
    if not sc:
        return set()
    out = {sc["affected_identity"], *(sc.get("critical_targets") or [])}
    for o in sc.get("setup_operations") or []:
        if isinstance(o, dict) and o.get("target"):
            out.add(o["target"])
    for a in sc.get("controlled_activity") if isinstance(sc.get("controlled_activity"), list) else []:
        for k in ("resource", "target_sa", "identity"):
            if a.get(k):
                out.add(a[k])
        if a.get("call") in ("cloud_run_invoke", "document_service_process", "document_service_process_burst"):
            out.add("document-service")
    return out


def _event_candidates(data: dict, t, runs: list[tuple]) -> tuple[list[str], str]:
    """Runs this event could belong to, and why. runs: (row, sc, identities, scope, start, end)."""
    if data.get("exercise"):
        tagged = [r.run_id for r, *_ in runs if data["exercise"] == f"run-{r.run_id}"]
        return tagged, "exercise tag"
    hits = []
    for row, sc, idents, scope, start, end in runs:
        if row.mode == "fixture" or t < start or (end is not None and t >= end):
            continue
        affected = sc["affected_identity"] if sc else None
        actor = data.get("actor_identity")
        # Recorded setup of this run's scenario targets the affected identity. Detection persists the label
        # "controlled_setup" (older rows / tests may carry "setup").
        related = actor in idents or (affected and data.get("session_issuer") == affected) or (
            affected and data.get("target_identity") == affected and data.get("classification") in SETUP_LABELS)
        if related:
            hits.append((row, scope))
    if len(hits) <= 1:
        return [h[0].run_id for h in hits], "run window + related identity"
    # Several runs plausible (e.g. near a switching boundary, same reporting identity): narrow by target/operation scope.
    targets = set(data.get("target_resources") or []) | ({data["target_identity"]} if data.get("target_identity") else set())
    narrowed = [r for r, scope in hits if targets & scope]
    return ([narrowed[0].run_id] if len(narrowed) == 1 else [r.run_id for r, _ in hits]), "target scope"


def _assign_events(rt: Runtime, db) -> dict[str, list[int]]:
    """Attribute unassigned events in the active environment cleanly."""
    env_id = rt.settings.environment_id
    rows = db.scalars(
        select(ScenarioRunRow)
        .where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.run_id.not_like("legacy-%"))
        .order_by(ScenarioRunRow.id)
    ).all()
    runs = []
    for row in rows:
        sc = _registry(rt).get(row.scenario_id)
        end = _details(row).get("ended_at")
        runs.append((row, sc, _run_identities(db, row, sc), _scenario_scope(sc), as_utc(row.created_at) - timedelta(seconds=5),
                     as_utc(inc.parse_time(end)) if end else None))
    # A request ID recorded for a run's controlled activity identifies that run exactly. It takes
    # precedence over time windows, which can be ambiguous at audit-log precision when one run is archived
    # and the next starts within the same second (both runs could otherwise "own" the event).
    by_request: dict[str, str] = {}
    for row, *_ in runs:
        if row.mode == "fixture":
            continue
        for req in _details(row).get("activity_requests") or []:
            if isinstance(req, dict) and req.get("request_id"):
                by_request.setdefault(req["request_id"], row.run_id)
    out: dict[str, list[int]] = {}
    ambiguous = []
    for ev in db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.run_id.is_(None))).all():
        data = json.loads(ev.normalized_data_json)
        owner = by_request.get(data.get("request_id") or "")
        if owner:
            out.setdefault(owner, []).append(ev.id)
            continue
        cands, why = _event_candidates(data, as_utc(ev.event_time), runs)
        if len(cands) == 1:
            out.setdefault(cands[0], []).append(ev.id)
        elif len(cands) > 1:
            ambiguous.append(ev.event_id)
    by_id = {r.run_id: r for r, *_ in runs}
    for rid, ids in out.items():
        _stamp(db, EventRow, ids, by_id[rid])
    if ambiguous:
        log.info("left %d event(s) unclassified: several scenario runs were plausible", len(ambiguous))
    return out


def _run_event_ids(db, row: ScenarioRunRow, sc: dict | None = None) -> list[int]:
    """Exercise-tagged events of this run (used right after a fixture run); live events go through _assign_events."""
    exercise = f"run-{row.run_id}"
    return [ev.id for ev in db.scalars(select(EventRow).where(EventRow.environment_id == row.environment_id, EventRow.run_id.is_(None))).all()
            if json.loads(ev.normalized_data_json).get("exercise") == exercise]


def attribute(db, row: ScenarioRunRow, sc: dict | None = None, new_event_ids: list[int] | None = None) -> dict:
    """Attach evidence and incidents to the run. Incidents are matched by their evidence events, never by identity.

    A detection whose supporting events belong to several runs is not moved into any of them (kept apart and noted).
    Late evidence for an archived run is recorded as a dated supplement; its frozen report is never rewritten."""
    ev_ids = _run_event_ids(db, row, sc) if new_event_ids is None else new_event_ids
    if new_event_ids is None:
        _stamp(db, EventRow, ev_ids, row)
    run_events = set(db.scalars(select(EventRow.event_id).where(EventRow.run_id == row.run_id)).all())
    if not run_events:
        return {"events": 0}
    candidates, split = [], []
    for incident in db.scalars(
        select(IncidentRow).where(
            IncidentRow.environment_id == row.environment_id,
            (IncidentRow.run_id.is_(None)) | (IncidentRow.run_id == row.run_id),
        )
    ).all():
        held = set(json.loads(incident.evidence_json or "{}").get("supporting_event_ids", []))
        if not held & run_events:
            continue
        owners = set(db.scalars(select(EventRow.run_id).where(EventRow.event_id.in_(held))).all()) - {None}
        if owners - {row.run_id}:
            split.append(incident.id)  # evidence spans several runs: never silently merged into one
            continue
        candidates.append(incident)
    d = _details(row)
    if split:
        d["cross_run_detections"] = sorted(set(d.get("cross_run_detections", [])) | set(split))
    if ev_ids and row.archived:
        from ..models import LateEvidenceSupplementRow
        from . import report_service

        new_ids = sorted(db.scalars(select(EventRow.event_id).where(EventRow.id.in_(ev_ids))).all())
        supp_entry = {"recorded_at": utcnow().isoformat(), "event_ids": new_ids,
                      "note": "arrived after the run was archived; the frozen report is unchanged"}
        d.setdefault("late_evidence", []).append(supp_entry)
        for ev_obj in db.scalars(select(EventRow).where(EventRow.id.in_(ev_ids))).all():
            db.add(LateEvidenceSupplementRow(
                environment_id=row.environment_id, workflow_id=row.workflow_id, run_id=row.run_id,
                scenario_id=row.scenario_id, event_id=ev_obj.event_id, event_time=ev_obj.event_time,
                details_json=json.dumps({"note": supp_entry["note"]}),
            ))
        report_service.append_supplement(
            db, environment_id=row.environment_id, kind="late_evidence",
            payload=supp_entry, workflow_id=row.workflow_id, run_id=row.run_id,
        )
    if candidates:
        classifications = {c.id: c.scenario_id for c in candidates}
        _stamp(db, IncidentRow, [c.id for c in candidates], row)
        if row.incident_id is None and not row.archived:
            matching = [c for c in candidates if classifications[c.id] == row.scenario_id] or candidates
            primary = sorted(matching, key=lambda c: (-c.severity_score, c.id))[0]
            row.incident_id = primary.id
            if classifications[primary.id] != row.scenario_id:
                d.setdefault("notes", []).append(f"detection classified the evidence as {classifications[primary.id] or 'unclassified'}")
        elif (row.incident_id is not None and not row.archived and row.active
              and row.status in ("SETTING_UP", "WAITING_FOR_EVIDENCE", "DETECTED") and row.simulation_id is None):
            # Out-of-order delivery (e.g. Scenario 2 role-session reads before their AssumeRole) can attach a partial,
            # differently classified detection first. Once a detection classified as THIS run's scenario exists, it
            # becomes the primary; the earlier one stays a related detection. Never changed after analysis/simulation.
            # The incident's scenario_id column is stamped with the run's scenario on attachment, so the detection's own
            # classification is read from its evidence.
            def detected_as(inc):
                return json.loads(inc.evidence_json or "{}").get("scenario_id")

            current = db.get(IncidentRow, row.incident_id)
            if current is not None and (detected_as(current) != row.scenario_id or current.status == "CLOSED"):
                matching = [c for c in candidates if c.id != current.id and detected_as(c) == row.scenario_id and c.status != "CLOSED"]
                if matching:
                    row.incident_id = sorted(matching, key=lambda c: (-c.severity_score, c.id))[0].id
                    d.setdefault("notes", []).append(
                        f"primary detection re-selected after later evidence (previously {detected_as(current) or 'unclassified'})")
        # Follow-up detections are part of the run's effective threat context (see incident_service._context).
        d["related_incident_ids"] = sorted({c.id for c in candidates if c.id != row.incident_id}
                                           | {i for i in d.get("related_incident_ids", []) if i != row.incident_id})
    _set_details(row, d)
    if row.active and row.incident_id and row.status in ("SETTING_UP", "WAITING_FOR_EVIDENCE"):
        _move(row, "DETECTED")
    return {"events": len(ev_ids)}


def on_ingest(rt: Runtime) -> dict:
    """Called after every ingestion: attribute new events to the single run they reliably belong to (active or archived).

    Attribution runs to a fixed point: attaching a detection to a run can make new identities attributable (the role of a
    controlled session issued to the affected identity - Scenario 2), so the role-session events of the same batch are
    attributed in the next pass instead of waiting for an unrelated later ingestion."""
    out: dict[str, int] = {}
    touched: set[str] = set()
    with session_scope() as db:
        for _ in range(MAX_ATTRIBUTION_PASSES):
            if db.scalar(select(EventRow.id).where(EventRow.run_id.is_(None)).limit(1)) is None:
                break
            assigned = _assign_events(rt, db)
            if not assigned:
                break
            for rid, ids in assigned.items():
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
                attribute(db, row, _registry(rt).get(row.scenario_id), new_event_ids=ids)
                out[rid] = out.get(rid, 0) + len(ids)
                touched.add(rid)
            db.flush()
        for rid in touched:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            if row.active and not row.archived:
                refresh_attack_snapshot(rt, db, row, _registry(rt).get(row.scenario_id))
    return out


def refresh_attack_snapshot(rt: Runtime, db, row: ScenarioRunRow, sc: dict | None) -> int | None:
    """Capture the initial attack snapshot once a detection is attributed, and an UPDATED immutable snapshot whenever
    the material evidence revision changes (e.g. the rest of an attack burst or downstream session activity arrives).
    Earlier snapshots are never modified; simulations keep their own source snapshot (stage simulation_source)."""
    if not row.incident_id or sc is None:
        return None
    incident = db.get(IncidentRow, row.incident_id)
    latest = _latest_snapshot(db, row.run_id, "attack")
    if latest is None:
        return _capture_attack(rt, db, row, sc)
    if latest.evidence_revision == evidence_revision(incident):
        return None
    return _capture_attack(rt, db, row, sc, fresh=True, supersedes=latest.id)


def reconcile_unfinished(rt: Runtime) -> list[str]:
    """Startup: runs interrupted mid-operation are marked FAILED + recovery required. No Firebase call is repeated."""
    env_id = rt.settings.environment_id
    fixed = []
    with session_scope() as db:
        for row in db.scalars(
            select(ScenarioRunRow).where(
                ScenarioRunRow.environment_id == env_id,
                # Legacy reset archives can still carry a pre-reset REMEDIATING status.
                # The independent intent journal is reconciled by lab_controller.
                ScenarioRunRow.active.is_(True),
                ScenarioRunRow.status.in_(["SETTING_UP", "REMEDIATING"]),
            )
        ).all():
            d = _details(row)
            d["recovery"] = {"required": True, "at": utcnow().isoformat(), "operation": row.status.lower(),
                             "reason": "the backend stopped while this operation was in progress; its outcome is unknown",
                             "next_action": "refresh discovery, then verify, roll back or reset the lab (nothing is retried automatically)"}
            row.recovery_required = True
            _set_details(row, d)
            _move(row, "FAILED")
            fixed.append(row.run_id)
    if fixed:
        from . import lab_controller
        lab_controller.mark_recovery_required(
            env_id,
            reason="Backend stopped while scenario operation was in progress.",
            failed_operation="startup.reconcile_unfinished",
            run_id=fixed[-1],
        )
    return fixed


def legacy_scope(rt: Runtime, incident_id: int) -> tuple[str, str] | None:
    """Ownership guard for the deprecated incident routes.

    * Incidents owned by a scenario run: only through that run while it is ACTIVE (the caller delegates to this module,
      so every scenario check - revisions, binding, eligibility - applies).
    * Scenario-less incidents (replay/diagnostics): rejected unless the legacy diagnostic workflow is enabled."""
    with session_scope() as db:
        incident = db.get(IncidentRow, incident_id)
        if incident is None:
            raise not_found(f"incident {incident_id}")
        if incident.run_id is None:
            if not rt.settings.legacy_incident_workflow:
                raise conflict("no_scenario_workflow", "this detection is not owned by a scenario run; workflows run only in the four "
                               "scenario workspaces")
            return None
        row = db.scalars(
            select(ScenarioRunRow).where(
                ScenarioRunRow.environment_id == rt.settings.environment_id,
                ScenarioRunRow.run_id == incident.run_id,
            )
        ).first()
        if row is None or not row.active:
            raise conflict("run_not_active", f"incident {incident_id} belongs to run {incident.run_id}, which is not active (read-only)")
        if row.incident_id != incident_id:
            raise conflict("not_primary_detection", f"incident {incident_id} is follow-up evidence of run {row.run_id}; use the scenario workspace")
        return row.scenario_id, row.run_id


def current_binding(scenario_id: str, run_id: str) -> dict:
    with session_scope() as db:
        row = _explicit_run(db, scenario_id, run_id)
        approval = (_details(row).get("approval") or {}) if row else {}
        return {k: approval.get(k) for k in BINDING_FIELDS}


def current_simulation_id(scenario_id: str, run_id: str) -> str | None:
    with session_scope() as db:
        row = _explicit_run(db, scenario_id, run_id)
        return row.simulation_id if row else None


def _capture_attack(rt: Runtime, db, row: ScenarioRunRow, sc: dict, fresh: bool = False, supersedes: int | None = None,
                    env=None, source_type: str | None = None) -> int:
    """Append an attack snapshot. fresh=True recomputes from the current threat context (an earlier analysis graph may
    predate the new material evidence)."""
    incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
    env = env if env is not None else rt.environment()
    analysis = json.loads(incident.analysis_json or "{}") if incident else {}
    if analysis.get("attack_graph") and not fresh:
        graph, revision, result = analysis["attack_graph"], analysis.get("analysis_revision"), analysis.get("attack")
    else:
        graph, result = _attack_graph(env, _ctx_for(sc, incident))
        revision = environment_revision(env)
    extra: dict = {"supersedes_snapshot_id": supersedes, "reason": "material evidence changed"} if supersedes else {}
    if incident is None:
        extra["reason"] = "configured topology discovered; detection evidence pending"
        if source_type is None:
            source_type = "configured_attack"
    elif source_type is None:
        source_type = "evidence_attack"
    return _snapshot(db, row, "attack", graph, revision, source_type=source_type, analysis=_analysis_digest(result),
                     incident=incident, env=env, **extra)


def capture_configured_attack(rt: Runtime, scenario_id: str, run_id: str) -> None:
    """Best-effort fresh post-setup snapshot before activity; never retry an applied setup on failure."""
    try:
        env = rt.environment(fresh=True)
        with session_scope() as db:
            row = _explicit_run(db, scenario_id, run_id)
            if row and row.active and row.status == "SETTING_UP" and not _latest_snapshot(db, run_id, "attack"):
                _capture_attack(rt, db, row, _scenario(rt, scenario_id), fresh=True, env=env)
    except Exception as exc:  # noqa: BLE001 - setup may already have changed the lab
        log.warning("configured attack snapshot unavailable for run %s: %s", run_id, exc)
        with session_scope() as db:
            row = _explicit_run(db, scenario_id, run_id)
            if row:
                details = _details(row)
                details.setdefault("notes", []).append("Configured attack snapshot unavailable: " + str(exc)[:300])
                _set_details(row, details)


def _invalidate_and_raise(run_id: str, reason: str, exc: Exception):
    """Persist an approval invalidation in its own transaction, then raise (the caller's rollback cannot undo it)."""
    with session_scope() as db:
        row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
        if row is not None:
            _invalidate_approval(db, row, reason)
            if row.status == "APPROVED" and "SIMULATED" in TRANSITIONS["APPROVED"]:
                _move(row, "SIMULATED")
    raise exc


def _invalidate_approval(db, row: ScenarioRunRow, reason: str) -> None:
    d = _details(row)
    if d.get("approval"):
        d["approval"]["valid"] = False
        d["approval"]["invalidated_reason"] = reason
        d.setdefault("approval_history", []).append(d.pop("approval"))
    _set_details(row, d)
    if row.incident_id:
        inc._supersede_pending(db, row.incident_id)


# ------------------------------------------------------------------------------------------------- archive / migration
def archive(rt: Runtime, db, row: ScenarioRunRow, status: str = "RESET", reason: str = "lab reset", env=None) -> None:
    """Finalise a run: invalidate approvals, freeze its report, capture the RESET snapshot and clear the active flag."""
    _invalidate_approval(db, row, reason)
    d = _details(row)
    d["ended_at"] = utcnow().isoformat()
    d["archive_reason"] = reason
    incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
    sessions = sessions_from_incident(json.loads(incident.evidence_json)) if incident else []
    now = utcnow()
    d["downstream_sessions"] = [{"session": s.id, "target_service_account": s.target_service_account, "issued_to": s.source_identity,
                                 "active": s.active_at(now), "expires_at": s.expires_at.isoformat() if s.expires_at else None}
                                for s in sessions]
    d.setdefault("outcome_status", row.status)  # security outcome reached before archival (kept apart from RESET)
    _set_details(row, d)
    if status in TRANSITIONS.get(row.status, set()):
        _move(row, status)
    if env is not None:
        sc = _registry(rt).get(row.scenario_id) or {"affected_identity": ""}
        graph, res = _attack_graph(env, _ctx_for(sc, incident))
        _snapshot(db, row, "reset", graph, environment_revision(env), reason=reason, analysis=_analysis_digest(res), env=env)
    row.active = False
    row.archived = True
    db.flush()
    try:
        from . import report_service
        d = _details(row)
        d["frozen_report"] = build_report(rt, db, row)
        _set_details(row, d)
        report_service.append_supplement(
            db, environment_id=row.environment_id, kind="reset",
            payload={"archived_run": row.run_id, "reason": reason, "status": status, "ended_at": d.get("ended_at")},
            workflow_id=row.workflow_id, run_id=row.run_id,
        )
    except Exception as exc:  # noqa: BLE001 - never block reset on reporting
        log.warning("report freeze failed for %s: %s", row.run_id, exc)


def migrate_legacy(rt: Runtime) -> dict:
    """One-time: attach pre-workspace incidents with a canonical scenario to archived runs; others become unclassified."""
    with session_scope() as db:
        if db.scalar(select(OperationRow.id).where(OperationRow.kind == "workspace_migration")):
            return {"skipped": True}
        migrated, unclassified = [], []
        last_run: dict[str, ScenarioRunRow] = {}
        for incident in db.scalars(select(IncidentRow).where(IncidentRow.run_id.is_(None)).order_by(IncidentRow.id)).all():
            if incident.scenario_id in CANONICAL_IDS:
                if incident.title.startswith("Follow-up: ") and incident.scenario_id in last_run:
                    row = last_run[incident.scenario_id]
                    d = _details(row)
                    d.setdefault("related_incident_ids", []).append(incident.id)
                    _set_details(row, d)
                else:
                    analysis = json.loads(incident.analysis_json or "{}")
                    stages = [s for s in analysis.get("stage_times", {}) if s != "CLOSED"]
                    legacy = {"EXECUTED": "REMEDIATED", "CLOSED": "DETECTED"}
                    status = legacy.get(stages[-1] if stages else incident.status, stages[-1] if stages else "DETECTED")
                    row = ScenarioRunRow(run_id=f"legacy-{incident.id}", scenario_id=incident.scenario_id,
                                         status=status if status in STATES else "DETECTED", active=False, archived=True,
                                         mode=incident.mode, incident_id=incident.id, created_at=incident.detected_at,
                                         details_json=json.dumps({"migrated_from_incident": incident.id, "legacy_status": incident.status,
                                                                  "ended_at": inc._iso(incident.updated_at)}))
                    db.add(row)
                    db.flush()
                    last_run[incident.scenario_id] = row
                incident.run_id = row.run_id
                migrated.append(incident.id)
                # Reliable relationships only: rows keyed by this incident and its own supporting events.
                for model in (SimulationRow, ActionRow, VerificationRow):
                    db.execute(update(model).where(model.incident_id == incident.id, model.run_id.is_(None))
                               .values(scenario_id=row.scenario_id, run_id=row.run_id))
                ids = json.loads(incident.evidence_json or "{}").get("supporting_event_ids", [])
                if ids:
                    db.execute(update(EventRow).where(EventRow.event_id.in_(ids), EventRow.run_id.is_(None))
                               .values(scenario_id=row.scenario_id, run_id=row.run_id))
            else:
                analysis = json.loads(incident.analysis_json or "{}")
                analysis["attribution"] = "unclassified"
                incident.analysis_json = json.dumps(analysis, default=str)
                unclassified.append(incident.id)
        out = {"migrated_incidents": migrated, "unclassified_incidents": unclassified,
               "note": "Attribution uses only the detection's own scenario classification and its supporting events; incidents "
                       "without a canonical scenario are left unclassified (never matched by title or identity)."}
        inc.record_operation(db, "workspace_migration", "database", out)
        return out


# ------------------------------------------------------------------------------------------------- read API
def run_summary(db, row: ScenarioRunRow | None) -> dict | None:
    """Evidence-backed headline figures of a run (None where the run has not produced them)."""
    if row is None:
        return None
    out = {"run_id": row.run_id, "status": row.status, "created_at": inc._iso(row.created_at), "severity": None, "severity_score": None,
           "affected_identity": None, "critical_before": None, "critical_after": None, "predicted_disruption": None,
           "actual_disruption": None, "security_status": None, "availability_status": None}
    incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
    if incident is not None:
        out.update(severity=incident.severity, severity_score=incident.severity_score, affected_identity=incident.affected_identity)
        attack = json.loads(incident.analysis_json or "{}").get("attack")
        if attack:
            out["critical_before"] = attack.get("reachable_critical")
    ver = db.scalars(select(VerificationRow).where(VerificationRow.run_id == row.run_id).order_by(VerificationRow.id.desc())).first()
    if ver is not None:
        res = json.loads(ver.result_json)
        out.update(critical_after=res.get("critical_assets_still_reachable"), predicted_disruption=ver.predicted_disruption,
                   actual_disruption=ver.actual_disruption, security_status=ver.security_status, availability_status=ver.availability_status)
    return out


def outcome_status(row: ScenarioRunRow) -> str:
    """The security outcome reached before archival (an archived run's status is RESET; its outcome is kept apart).
    Runs archived before outcomes were stored fall back to their last recorded non-RESET stage."""
    d = _details(row)
    if d.get("outcome_status"):
        return d["outcome_status"]
    if row.status == "RESET":
        stages = [k for k in (d.get("stage_times") or {}) if k != "RESET"]
        if stages:
            return stages[-1]
    return row.status


def list_scenarios(rt: Runtime) -> list[dict]:
    env_id = rt.settings.environment_id
    with session_scope() as db:
        out = []
        for sc in _registry(rt).all():
            active = _active_for(db, sc["id"], env_id)
            last = _latest_for(db, sc["id"], env_id)
            out.append({**_registry(rt).public(sc), "status": active.status if active else "READY",
                        "active": active is not None, "active_run_id": active.run_id if active else None,
                        "workspace_state": "active" if active else ("historical" if last else "never_executed"),
                        "last_completed_status": outcome_status(last) if last else None,
                        "last_run": run_dict(last) if last else None, "has_history": last is not None,
                        "summary": run_summary(db, last)})
        return out


def active(rt: Runtime) -> dict | None:
    env_id = rt.settings.environment_id
    with session_scope() as db:
        row = _active_row(db, env_id)
        if row is None:
            return None
        if row.status == "WAITING_FOR_EVIDENCE":
            attribute(db, row, _scenario(rt, row.scenario_id))
            if row.status == "DETECTED":
                refresh_attack_snapshot(rt, db, row, _scenario(rt, row.scenario_id))
        return run_dict(row)


def simulation_context(db, row: ScenarioRunRow) -> dict | None:
    if not row.simulation_id:
        return None
    return (_details(row).get("simulations") or {}).get(row.simulation_id)


def evaluate_simulation_validity(rt: Runtime, db, row: ScenarioRunRow, env=None) -> dict:
    """Compare the immutable context a simulation was computed on with the current state.

    Historical (non-active) runs stay readable but are never executable."""
    ctx = simulation_context(db, row)
    incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
    if ctx is None:
        return {"valid": False, "stale": False, "stale_reasons": ["no_simulation"], "original": None, "current": None,
                "execution_eligible": False, "next_action": "simulate"}
    env = env or rt.environment()
    current = {"environment_revision": environment_revision(env), "evidence_revision": evidence_revision(incident),
               "threat_context_revision": threat_context_revision(incident), "dependency_revision": dependency_revision(env),
               "affected_identity": incident.affected_identity if incident else None,
               "sessions": [(s["session"], s["active"]) for s in session_context(incident)]}
    original = {k: ctx.get(k) for k in current}
    original["sessions"] = [tuple(x) for x in ctx.get("sessions", [])]
    reasons = []
    if not row.active:
        reasons.append("run_not_active")
    if original["environment_revision"] != current["environment_revision"]:
        reasons.append("environment_changed")
    if original["evidence_revision"] != current["evidence_revision"]:
        reasons.append("evidence_changed")
    if original["threat_context_revision"] != current["threat_context_revision"]:
        reasons.append("threat_context_changed")
    if original["affected_identity"] != current["affected_identity"]:
        reasons.append("identity_changed")
    if original["sessions"] != current["sessions"]:
        reasons.append("session_context_changed")
    if original["dependency_revision"] != current["dependency_revision"]:
        reasons.append("dependencies_changed")
    stale = bool(reasons)
    nxt = None
    if "run_not_active" in reasons:
        nxt = "run the scenario again to create an active run"
    elif {"evidence_changed", "threat_context_changed", "identity_changed", "session_context_changed"} & set(reasons):
        nxt = "re-analyze and re-simulate"
    elif reasons:
        nxt = "re-simulate"
    return {"valid": not stale, "stale": stale, "stale_reasons": reasons, "original": original, "current": current,
            "execution_eligible": not stale, "next_action": nxt, "simulation_id": row.simulation_id}


def workspace(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    env_id = rt.settings.environment_id
    with session_scope() as db:
        row = _resolve_read(db, scenario_id, run_id, env_id)
        if row is not None and row.active and row.status == "WAITING_FOR_EVIDENCE":
            attribute(db, row, sc)
            if row.status == "DETECTED":
                refresh_attack_snapshot(rt, db, row, sc)
        other = _active_row(db, env_id)
        state = "never_executed" if row is None else ("active" if row.active else ("failed" if row.status == "FAILED" else "historical"))
        base = {"scenario": _registry(rt).public(sc), "scenario_id": scenario_id, "mode": rt.settings.mode,
                "environment_id": env_id, "workflow_id": row.workflow_id if row else None,
                "status": row.status if row else "READY", "lifecycle_status": row.status if row else "READY",
                "last_completed_status": outcome_status(row) if row else None,
                "run": run_dict(row) if row else None, "run_id": row.run_id if row else None,
                "active": bool(row and row.active), "archived": bool(row and row.archived), "historical": bool(row and not row.active),
                "never_executed": row is None, "workspace_state": state,
                "other_active": run_dict(other) if other and other.scenario_id != scenario_id else None,
                "incident": None, "analysis": None, "simulation": None, "approval": None, "execution": None,
                "verification": None, "rollback": None, "recovery": None, "data_sources": [],
                "available_stages": ["baseline", "attack"], "available_snapshot_stages": ["baseline", "attack"],
                "execution_eligibility": {"mutations_allowed": False,
                                          "reason": "scenario has not been run" if row is None else
                                          ("active run" if row.active else "historical run (read-only)")},
                "revisions": {}}
        if row is None:
            base["attack_preview"] = True
            return base
        base["execution_eligibility"]["mutations_allowed"] = bool(row.active)
        stages = {s for s in db.scalars(select(ScenarioSnapshotRow.stage).where(ScenarioSnapshotRow.run_id == row.run_id))}
        d = _details(row)
        base["recovery"] = d.get("recovery")
        base["data_sources"] = sorted({x for x in db.scalars(select(EventRow.data_source).where(EventRow.run_id == row.run_id)) if x})
        incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
        env = rt.environment() if row.active else None
        if incident is not None:
            data = inc.incident_dict(incident)
            analysis = data.pop("analysis", {}) or {}
            base["incident"] = {k: data[k] for k in ("id", "title", "severity", "severity_score", "status", "affected_identity",
                                                     "detected_at", "mitre", "evidence") if k in data}
            if analysis.get("attack"):
                base["analysis"] = {"attack": analysis["attack"], "oracle": analysis.get("oracle"),
                                    "environment_revision": analysis.get("analysis_revision"), "analyzed_at": analysis.get("analyzed_at")}
            sim = analysis.get("simulation")
            if sim and row.simulation_id:
                validity = evaluate_simulation_validity(rt, db, row, env) if row.active else {
                    "valid": False, "stale": False, "stale_reasons": ["run_not_active"], "execution_eligible": False,
                    "next_action": "run the scenario again to create an active run", "simulation_id": row.simulation_id,
                    "original": simulation_context(db, row), "current": None}
                base["simulation"] = {"simulation_id": row.simulation_id, "recommendation": sim["recommendation"],
                                      "environment_revision": sim["environment_revision"], "created_at": sim["created_at"],
                                      "evaluation_timestamp": sim.get("evaluation_timestamp"), "validity": validity,
                                      "context": simulation_context(db, row)}
                stages.add("predicted")
            ver = db.scalars(select(VerificationRow).where(VerificationRow.run_id == row.run_id)
                             .order_by(VerificationRow.id.desc())).first()
            base["verification"] = inc.verification_dict(ver) if ver else None
            base["revisions"] = {"evidence_revision": evidence_revision(incident), "threat_context_revision": threat_context_revision(incident),
                                 "audit_evidence_revision": audit_evidence_revision(incident),
                                 "session_context_revision": _digest(session_context(incident)),
                                 "dependency_revision": dependency_revision(env) if env is not None else None,
                                 "environment_revision": environment_revision(env) if env is not None else None}
        approval = d.get("approval")
        if approval:
            approval = {k: v for k, v in approval.items() if k != "approval_token"}
            if approval.get("valid"):
                if row.status != "APPROVED":
                    approval.update(valid=False, consumed=row.status in ("REMEDIATING", "REMEDIATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED"),
                                    invalidated_reason="executed (approval consumed)")
                elif not row.active:
                    approval.update(valid=False, invalidated_reason="run is no longer active")
                elif as_utc(inc.parse_time(approval["expiry"])) < utcnow():
                    approval.update(valid=False, expired=True, invalidated_reason="approval expired")
                else:
                    v = (base.get("simulation") or {}).get("validity") or {}
                    if v.get("stale"):
                        approval.update(valid=False, invalidated_reason="simulation is stale: " + ", ".join(v["stale_reasons"]))
            base["approval"] = approval
        base["execution"] = d.get("execution")
        base["rollback"] = d.get("rollback")
        base["available_stages"] = base["available_snapshot_stages"] = [s for s in STAGES if s in stages or s == "baseline"]
        return base


def _held_by_scenario_incidents(db, env_id: str | None = None) -> set[str]:
    target = env_id or _env_id()
    held = set()
    for i in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == target, IncidentRow.run_id.is_not(None))).all():
        held |= set(json.loads(i.evidence_json or "{}").get("supporting_event_ids", []))
    return held


def evidence(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    _scenario(rt, scenario_id)
    env_id = rt.settings.environment_id
    with session_scope() as db:
        row = _resolve_read(db, scenario_id, run_id, env_id)
        held = _held_by_scenario_incidents(db, env_id)
        # Unclassified: events not owned by any scenario run in this environment
        unclassified = [inc.event_dict(e) for e in db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.run_id.is_(None))
                                                             .order_by(EventRow.event_time.desc()).limit(300)).all()
                        if e.event_id not in held]
        detections = [inc.incident_summary(r) for r in db.scalars(select(IncidentRow).where(IncidentRow.environment_id == env_id, IncidentRow.run_id.is_(None))
                                                                   .order_by(IncidentRow.id.desc()).limit(50)).all()]
        out = {"scenario_id": scenario_id, "run_id": row.run_id if row else None, "historical": bool(row and not row.active),
               "events": [], "incident": None, "related_incidents": [], "unclassified_events": unclassified[:150],
               "unattributed_detections": detections, "late_evidence": []}
        if row is None:
            return out
        out["late_evidence"] = _details(row).get("late_evidence", [])
        out["events"] = [inc.event_dict(e) for e in db.scalars(select(EventRow).where(EventRow.run_id == row.run_id)
                                                                .order_by(EventRow.event_time)).all()]
        if row.incident_id:
            i = db.get(IncidentRow, row.incident_id)
            d = inc.incident_dict(i)
            d.pop("analysis", None)
            # Effective threat context: aggregate supporting evidence of every detection of this identity in the run.
            evs = inc.run_threat_evidence(i)
            agg = dict(d["evidence"])
            agg["supporting_event_ids"] = sorted({x for ev in evs for x in ev.get("supporting_event_ids", [])})
            agg["evidence"] = [e for ev in evs for e in ev.get("evidence", [])]
            agg["timeline"] = sorted([t for ev in evs for t in ev.get("timeline", [])], key=lambda t: str(t.get("time")))
            d["evidence"] = agg
            d["aggregated_incidents"] = len(evs)
            out["incident"] = d
        out["related_incidents"] = [inc.incident_summary(r) for r in
                                    (db.get(IncidentRow, x) for x in _details(row).get("related_incident_ids", [])) if r]
        return out


def history(rt: Runtime, scenario_id: str) -> list[dict]:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        return [run_dict(r) for r in db.scalars(
            select(ScenarioRunRow)
            .where(ScenarioRunRow.environment_id == rt.settings.environment_id, ScenarioRunRow.scenario_id == scenario_id)
            .order_by(ScenarioRunRow.id.desc())
        ).all()]


# ------------------------------------------------------------------------------------------------- graph
def _graph_payload(sc_id, run_id, stage, graph, revision, captured_at=None, **extra) -> dict:
    return {"scenario_id": sc_id, "run_id": run_id, "stage": stage, "available": graph is not None, "graph": graph,
            "environment_revision": revision, "captured_at": captured_at,
            "counts": {"nodes": len(graph["nodes"]), "edges": len(graph["edges"])} if graph else None, **extra}


def _snap_meta(snap: ScenarioSnapshotRow) -> dict:
    """Snapshot identity + the analysis facts captured WITH the graph (paths, exposure, services): the UI never mixes them
    with current state."""
    details = json.loads(snap.details_json or "{}")
    return {"snapshot_id": snap.id, "evidence_revision": snap.evidence_revision, "threat_context_revision": snap.threat_context_revision,
            "source_type": snap.source_type, "simulation_id": snap.simulation_id, "analysis": details.pop("analysis", None),
            "snapshot_details": details}


def _source_snapshot(db, row: ScenarioRunRow, simulation_id: str | None) -> ScenarioSnapshotRow | None:
    if simulation_id:
        snap = db.scalars(select(ScenarioSnapshotRow).where(ScenarioSnapshotRow.run_id == row.run_id, ScenarioSnapshotRow.stage == "simulation_source",
                                                            ScenarioSnapshotRow.simulation_id == simulation_id).order_by(ScenarioSnapshotRow.id.desc())).first()
        if snap:
            return snap
    return _latest_snapshot(db, row.run_id, "simulation_source")


def _executed_ops(db, row: ScenarioRunRow) -> list[dict]:
    d = _details(row)
    action_id = (d.get("approval") or {}).get("action_id") or next((a.get("action_id") for a in reversed(d.get("approval_history", [])) if a.get("action_id")), None)
    action = db.get(ActionRow, action_id) if action_id else None
    return json.loads(action.planned_changes_json).get("ops", []) if action else []


def _unavailable(sc_id, run_id, stage, reason) -> dict:
    return {**_graph_payload(sc_id, run_id, stage, None, None), "reason": reason}


def graph(rt: Runtime, scenario_id: str, stage: str = "baseline", strategy_id: str | None = None,
          simulation_id: str | None = None, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    if stage not in STAGES:
        raise bad_request("invalid_stage", f"stage must be one of {', '.join(STAGES)}")
    with session_scope() as db:
        row = _resolve_read(db, scenario_id, run_id, rt.settings.environment_id)
        rid = row.run_id if row else None
        if stage == "baseline":
            snap = _latest_snapshot(db, rid, "baseline") if row else None
            if snap:
                return _graph_payload(scenario_id, rid, stage, json.loads(snap.graph_json), snap.environment_revision,
                                      inc._iso(snap.created_at), **_snap_meta(snap))
            env = baseline_environment(rt)
            return _graph_payload(scenario_id, None, stage, to_cytoscape(build_graph(env)), environment_revision(env),
                                  derived=True, note="Approved baseline derived from the current configuration.")
        if stage == "attack":
            snap = _latest_snapshot(db, rid, "attack") if row else None
            if snap:
                return _graph_payload(scenario_id, rid, stage, json.loads(snap.graph_json), snap.environment_revision,
                                      inc._iso(snap.created_at), **_snap_meta(snap))
            if row is not None:
                return _unavailable(scenario_id, rid, stage, "no attack evidence attributed to this run yet")
            env = baseline_environment(rt)
            ops = [ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]]
            g, result = _attack_graph(apply_ops(env, ops), _ctx_for(sc, None))
            return _graph_payload(scenario_id, None, stage, g, None, preview=True,
                                  note="PREVIEW: predicted attack surface if this scenario were run (not executed).",
                                  reachable_critical=result["reachable_critical"], analysis=_analysis_digest(result))
        if row is None:
            return _unavailable(scenario_id, None, stage, "scenario has not been run")
        if stage == "predicted":
            if not row.simulation_id:
                return _unavailable(scenario_id, rid, stage, "no simulation for this run")
            if simulation_id and simulation_id != row.simulation_id:
                return _unavailable(scenario_id, rid, stage, f"simulation {simulation_id} is not current ({row.simulation_id})")
            res = _strategy_rows(db, row)
            chosen = next((r for r in res if r["strategy_id"] == strategy_id), None) if strategy_id else None
            if chosen is None:
                rec = json.loads(db.get(IncidentRow, row.incident_id).analysis_json)["simulation"]["recommendation"]["strategy_id"]
                chosen = next((r for r in res if r["strategy_id"] == (strategy_id or rec)), None)
            if chosen is None or not chosen.get("predicted_graph"):
                return _unavailable(scenario_id, rid, stage, f"strategy {strategy_id or '(recommended)'} has no predicted graph "
                                    "(inapplicable or not simulated)")
            before = _source_snapshot(db, row, row.simulation_id)
            before_graph = json.loads(before.graph_json) if before else None
            diff = graph_diff(before_graph, chosen["predicted_graph"], ops=chosen.get("ops"), evidence_quality="predicted",
                              before_analysis=json.loads(before.details_json or "{}").get("analysis") if before else None,
                              after_analysis={"reachable_critical": chosen.get("critical_after") or [], "unknown_critical": chosen.get("unknown_critical_after") or []})
            return _graph_payload(scenario_id, rid, stage, chosen["predicted_graph"], chosen.get("after_revision"),
                                  simulation_id=row.simulation_id, strategy_id=chosen["strategy_id"], diff=diff,
                                  source_snapshot_id=before.id if before else None, prediction=True,
                                  analysis={"reachable_critical": chosen.get("critical_after"), "unknown_critical": chosen.get("unknown_critical_after"),
                                            "residual_paths": chosen.get("residual_paths"), "paths": None},
                                  overlay=diff_overlay(before_graph, chosen["predicted_graph"], diff))
        snap = _latest_snapshot(db, rid, stage)
        if snap is None:
            reasons = {"actual": "not verified yet - the Actual graph is captured after remediation verification",
                       "rolled_back": "no rollback has been performed", "reset": "run has not been reset"}
            return _unavailable(scenario_id, rid, stage, reasons[stage])
        g = json.loads(snap.graph_json)
        approved_sim = (_details(row).get("approval") or {}).get("simulation_id") or row.simulation_id
        ref = _source_snapshot(db, row, approved_sim) or _latest_snapshot(db, rid, "attack")
        ops = _executed_ops(db, row) if stage == "actual" else []
        details = json.loads(snap.details_json or "{}")
        complete = details.get("discovery_complete", True)
        # An actual discovery snapshot is "observed"; it is "verified" only when the live security verification passed.
        quality = "verified" if stage == "actual" and details.get("security_status") == "PASS" and complete else "observed"
        ref_analysis = json.loads(ref.details_json or "{}").get("analysis") if ref else None
        diff = graph_diff(json.loads(ref.graph_json), g, ops=ops, discovery_complete=complete, evidence_quality=quality,
                          before_analysis=ref_analysis, after_analysis=details.get("analysis"),
                          guardrail_visibility=details.get("guardrail_visibility", "complete"),
                          authorization_uncertainty=details.get("authorization_uncertainty")) if ref else None
        return _graph_payload(scenario_id, rid, stage, g, snap.environment_revision, inc._iso(snap.created_at), diff=diff,
                              reference_snapshot_id=ref.id if ref else None,
                              overlay=diff_overlay(json.loads(ref.graph_json), g, diff) if ref else None, **_snap_meta(snap))


# ------------------------------------------------------------------------------------------------- lifecycle: preview / run
def _switch_plan(rt: Runtime, scenario_id: str, env, cutoff=None) -> dict:
    """Everything a scenario activation will do, in order: restore the previous configuration (keeping known sessions
    contained), verify the baseline, archive the active run, then apply the requested scenario's setup."""
    from .lab_reset import known_sessions, restoration_plan, session_exposure

    sc = _scenario(rt, scenario_id)
    with session_scope() as db:
        prev = _active_row(db, rt.settings.environment_id)
        prev_id = prev.run_id if prev else None
    sessions = known_sessions(environment_id=rt.settings.environment_id)
    if cutoff is None and scenario_id == "risky_privileged_session" and not rt.settings.is_fixture:
        rep = env.identity("reports")
        if rep and rep.block_elevated_claims:
            if rep.custom_claims.get("elevated_role"):
                raise conflict("session_baseline_required", "Remove the existing elevated claim through an authorized Lab Reset before preparing another privileged session.")
            from ..adapters.firebase_auth import sign_in_user, verify_firebase_id_token
            marker = sign_in_user(rt.settings, "reports", rep.email)
            marker_claims = verify_firebase_id_token(marker["idToken"], rt.settings.firebase_project_id)
            if (not rep.uid or marker.get("localId") != rep.uid or marker_claims.get("sub") != rep.uid
                    or marker_claims.get("elevated_role") is not None or not marker_claims.get("auth_time")):
                raise conflict("session_watermark_unverified", "Could not establish a verified non-elevated Firebase session watermark.")
            cutoff = datetime.fromtimestamp(int(marker_claims["auth_time"]) + 1, tz=timezone.utc)
    cutoff = cutoff or utcnow()
    restore, notes = restoration_plan(env, rt.lab, True, sessions, cutoff=cutoff)
    setup = [ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]]
    if scenario_id == "risky_privileged_session":
        rep = env.identity("reports")
        restored_rep = apply_ops(env, restore).identity("reports")
        if not rt.settings.is_fixture and restored_rep and restored_rep.block_elevated_claims and rep and not rep.block_elevated_claims:
            raise conflict("session_baseline_required", "Restore and verify the baseline before preparing a new privileged session; the restoration plan would add session protection.")
        if rep and rep.block_elevated_claims:
            # A verified non-elevated Firebase sign-in established this frozen cutoff;
            # old tokens have auth_time strictly before it, including same-second tokens.
            setup.insert(
                0,
                ChangeOp(
                    op="restrict_firebase_sessions",
                    target="reports",
                    target_type="session_controls",
                    resource_name=rep.resource_name,
                    min_auth_time=max(int(rep.session_min_auth_time or 0), int(cutoff.timestamp())),
                    block_elevated_claims=False,
                    description="Preserve min_auth_time against older tokens while permitting fresh Scenario 2 sign-in",
                ),
            )
    digest = _digest({"restore": [o.model_dump(mode="json") for o in restore], "setup": [o.model_dump(mode="json") for o in setup],
                      "previous_run": prev_id, "scenario": scenario_id})
    return {"restore": restore, "setup": setup, "notes": notes, "sessions": sessions, "previous_run": prev_id, "cutoff": cutoff,
            "session_exposure": session_exposure(env, sessions), "digest": digest}


def preview(rt: Runtime, scenario_id: str) -> dict:
    from .lab_reset import freeze_plan, ops_digest

    out = scenario_service.preview(rt, scenario_id)
    env = rt.environment(fresh=True)
    plan = _switch_plan(rt, scenario_id, env)
    with session_scope() as db:
        other = _active_row(db)
        # The approval covers exactly these stored operations (restore + setup, with the frozen session-restriction cutoff),
        # the active run, the environment and the known-session context. Execution never regenerates them.
        token, frozen = freeze_plan(db, "scenario_activation", scenario_id, plan["restore"] + plan["setup"], env, plan["sessions"],
                                    rt.settings.approval_ttl_seconds,
                                    {"previous_run": plan["previous_run"], "scenario": scenario_id, "restore_count": len(plan["restore"]),
                                     "setup_digest": ops_digest(plan["setup"])}, cutoff=plan["cutoff"], project_id=rt.lab.project_id)
    out["operation_token"] = token
    out["expires_at"] = frozen["expires_at"]
    plan["digest"] = frozen["op_digest"]
    out["baseline_restoration"] = [describe_op(o, env) for o in plan["restore"]]
    out["active_run"] = run_dict(other) if other else None
    out["previous_run"] = plan["previous_run"]
    out["known_sessions"] = plan["session_exposure"]
    out["notes"] = plan["notes"]
    out["op_digest"] = plan["digest"]
    out["service_impact"] = [{"id": s["id"], "name": s["name"], "status": s["operational_status"]} for s in evaluate_services(env)]
    out["preconditions"] = scenario_service.live_preconditions(rt, _scenario(rt, scenario_id))
    out["execution_mode"] = rt.execution_mode(env)
    out["isolation"] = ((f"Active run {other.run_id} ({other.scenario_id}) will be archived; " if other else "")
                        + "the previous configuration is restored and the baseline verified before this scenario is applied."
                        + ("" if rt.settings.is_fixture else " The whole sequence is one approved operation; it aborts if the baseline cannot be verified."))
    return out


def mark_recovery(operation: str, reason: str, environment_id: str | None = None, *, workflow_id: str | None = None, run_id: str | None = None) -> None:
    from . import lab_controller

    env_id = environment_id or _env_id()
    active_rid = run_id
    with session_scope() as db:
        row = _active_row(db, env_id)
        if row is not None:
            active_rid = active_rid or row.run_id
            row.recovery_required = True
            d = _details(row)
            d["recovery"] = {"required": True, "at": utcnow().isoformat(), "operation": operation, "reason": reason,
                             "next_action": "inspect the residual differences, then reset again (with containment) or wait for session expiry"}
            _set_details(row, d)
    # Persist lab-level recovery requirement unconditionally (even when zero active scenario row exists!)
    lab_controller.mark_recovery_required(
        env_id, reason=reason, failed_operation=operation, workflow_id=workflow_id, run_id=active_rid,
    )


def stage_prepare_plan(rt: Runtime, scenario_id: str, env=None, prev_run_id: str | None = None, cutoff=None) -> dict:
    """Extracted Stage Helper: compute baseline restoration + scenario setup plan cleanly."""
    env = env if env is not None else rt.environment(fresh=True)
    return _switch_plan(rt, scenario_id, env, cutoff=cutoff)


def stage_restore_baseline(
    rt: Runtime,
    env,
    restore_ops: list[ChangeOp],
    approved_by: str | None,
    *,
    owner_kind: str | None = None,
    owner_id: str | None = None,
    fencing_token: int = 0,
    automatic: str | None = None,
) -> list[dict]:
    """Extracted Stage Helper: restore prior deviations ONCE with optional operation intent journaling."""
    from .lab_reset import apply_restoration

    if not restore_ops:
        return []
    return apply_restoration(
        rt, env, restore_ops, approved_by, dry=False, automatic=automatic,
        owner_kind=owner_kind, owner_id=owner_id, fencing_token=fencing_token,
    )


def stage_verify_baseline(rt: Runtime, before_env, sessions: list) -> tuple[Any, dict]:
    """Extracted Stage Helper: fresh discovery + actual/model baseline check against the restored env."""
    from .lab_reset import actual_verification, verify_reset

    env = rt.environment(fresh=True)
    actual = actual_verification(rt, env, sessions)
    check = verify_reset(env, rt.lab, True, sessions, actual=actual, fixture=rt.settings.is_fixture)
    return env, check


def stage_archive_previous_run(rt: Runtime, prev_id: str | None, env, scenario_id: str) -> None:
    """Extracted Stage Helper: atomically archive superseded active run if any."""
    if not prev_id:
        return
    with session_scope() as db:
        prev = db.scalars(
            select(ScenarioRunRow).where(
                ScenarioRunRow.environment_id == rt.settings.environment_id,
                ScenarioRunRow.run_id == prev_id,
            )
        ).one()
        archive(rt, db, prev, reason=f"superseded by a new run of {scenario_id}", env=env)


def stage_activate_scenario(
    rt: Runtime,
    scenario_id: str,
    req: ScenarioRunRequest,
    *,
    env,
    plan: dict,
    check: dict,
    restored: list[dict],
    prev_id: str | None,
    workflow_id: str | None = None,
    owner_id: str | None = None,
    fencing_token: int = 0,
) -> dict:
    """Extracted Stage Helper: create active run, apply setup + activity ONCE, journaled if owned."""
    sc = _scenario(rt, scenario_id)
    fixture = rt.settings.is_fixture
    run_id = uuid.uuid4().hex[:10]
    baseline_rev = environment_revision(env)
    with session_scope() as db:
        row = ScenarioRunRow(
            environment_id=rt.settings.environment_id,
            workflow_id=workflow_id,
            run_id=run_id,
            scenario_id=scenario_id,
            status="SETTING_UP",
            active=True,
            archived=False,
            mode=rt.settings.mode,
            baseline_revision=baseline_rev,
            details_json=json.dumps(
                {
                    "stage_times": {"SETTING_UP": utcnow().isoformat()},
                    "baseline_restored": restored,
                    "previous_run": prev_id,
                    "baseline_check": {k: check[k] for k in ("configuration_restored", "known_sessions_contained", "legitimate_services_verified")},
                    "activation_digest": plan["digest"],
                },
                default=str,
            ),
        )
        db.add(row)
        db.flush()
        _snapshot(db, row, "baseline", to_cytoscape(build_graph(env)), baseline_rev, verified=True, source_type="baseline")
        if workflow_id:
            from ..models import ScenarioWorkflowRow
            from . import lab_controller, report_service

            wf = db.get(ScenarioWorkflowRow, workflow_id)
            if wf is not None:
                wf.run_id = run_id
                wf.updated_at = utcnow()
            report_service.attach_run_id_to_pending_report(db, workflow_id, run_id)
            lab_controller.bump_context_revision(db, rt.settings.environment_id)
    try:
        token_ctx = scenario_service.set_intent_owner(owner_id, fencing_token)
        try:
            result = scenario_service.run(rt, scenario_id, req, run_id=run_id, preconsumed=True, approved_setup_ops=plan["setup"])
        finally:
            scenario_service.reset_intent_owner(token_ctx)
    except Exception as exc:
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).one()
            d = _details(row)
            d["recovery"] = {
                "required": True,
                "at": utcnow().isoformat(),
                "operation": "setup",
                "reason": f"{type(exc).__name__}: {exc}",
                "next_action": "refresh discovery, then reset the lab",
            }
            row.recovery_required = True
            _set_details(row, d)
            _move(row, "FAILED")
        raise
    with session_scope() as db:
        row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).one()
        status = result.get("status")
        details = _details(row)
        details["activity_status"] = status
        if result.get("ingestion_error"):
            details["ingestion_error"] = result["ingestion_error"]
        if not fixture:
            observed = {r.get("request_id"): r for r in result.get("activity_results", []) if r.get("request_id")}
            requests = details.get("activity_requests") or []
            for request in requests:
                result_item = observed.get(request.get("request_id"))
                if result_item:
                    request["outcome"] = result_item.get("outcome")
                    request["detail"] = result_item.get("detail")
            details["activity_requests"] = requests
        _set_details(row, details)
        if status == "SETUP_FAILED":
            d = _details(row)
            partial = result.get("partially_applied")
            d["recovery"] = {
                "required": partial is not False,
                "at": utcnow().isoformat(),
                "operation": "setup",
                "reason": "scenario setup failed"
                + (" after some changes were applied" if partial is True else " (no change applied)" if partial is False else " (whether changes were applied is unknown)"),
                "results": result.get("setup_results"),
                "error": result.get("error"),
                "partially_applied": partial,
                "next_action": "; ".join(result.get("recovery_steps") or ["reset the lab"]),
            }
            row.recovery_required = partial is not False
            _set_details(row, d)
            _move(row, "FAILED")
        elif status == "ACTIVITY_FAILED":
            d = _details(row)
            d["recovery"] = {
                "required": True,
                "at": utcnow().isoformat(),
                "operation": "activity",
                "reason": "scenario setup applied but no controlled activity step succeeded",
                "activity_results": result.get("activity_results"),
                "problems": result.get("activity_problems"),
                "next_action": "; ".join(dict.fromkeys(p["recovery"] for p in result.get("activity_problems") or []))
                or "reset the lab and re-run",
            }
            row.recovery_required = True
            _set_details(row, d)
            _move(row, "FAILED")
        else:
            if status == "ACTIVITY_PARTIAL":
                d = _details(row)
                d.setdefault("notes", []).append("some controlled activity steps failed; evidence may be incomplete")
                d["activity_problems"] = result.get("activity_problems")
                _set_details(row, d)
            attribute(db, row, sc)
            if row.status == "SETTING_UP":
                _move(row, "WAITING_FOR_EVIDENCE")
            if row.status == "DETECTED":
                refresh_attack_snapshot(rt, db, row, sc)
        out_run = run_dict(row)
    return {**result, "run_id": run_id, "run": out_run, "baseline_restoration": restored, "baseline_check": check}


def stage_capture_attack_state(rt: Runtime, scenario_id: str, run_id: str) -> dict | None:
    """Extracted Stage Helper: fresh discovery of configured attack topology prior to detection arrival."""
    sc = _scenario(rt, scenario_id)
    # The pre-activity snapshot usually exists already. Check before
    # contacting Firebase, then recheck after I/O in case evidence arrived.
    with session_scope() as db:
        row = _explicit_run(db, scenario_id, run_id, rt.settings.environment_id)
        if not row or not row.active or row.status != "WAITING_FOR_EVIDENCE" or _latest_snapshot(db, run_id, "attack"):
            return run_dict(row) if row else None
    configured_env = rt.environment(fresh=True)
    with session_scope() as db:
        row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).one()
        if row.active and row.status == "WAITING_FOR_EVIDENCE" and not _latest_snapshot(db, run_id, "attack"):
            _capture_attack(rt, db, row, sc, fresh=True, env=configured_env, source_type="configured_attack")
        return run_dict(row)


def reconcile_run_evidence(rt: Runtime, scenario_id: str, run_id: str) -> dict:
    """Re-run incremental detection if early live events arrived before run/setup metadata finalized, then attribute."""
    sc = _scenario(rt, scenario_id)
    env_id = rt.settings.environment_id
    if not rt.settings.is_fixture:
        rerun_since = None
        with session_scope() as db:
            row = _explicit_run(db, scenario_id, run_id, env_id)
            if row is not None and row.active and not row.archived and row.simulation_id is None:
                since = as_utc(row.created_at) - timedelta(seconds=60)
                has_live = db.scalar(
                    select(EventRow.id)
                    .where(
                        EventRow.environment_id == env_id,
                        EventRow.data_source == "live",
                        EventRow.event_time >= since,
                    )
                    .limit(1)
                )
                if has_live is not None:
                    rerun_since = since
        if rerun_since is not None:
            inc.run_detection(rt, rerun_since)
    attr = on_ingest(rt)
    with session_scope() as db:
        row = _explicit_run(db, scenario_id, run_id, env_id)
        if row is not None and row.active:
            attribute(db, row, sc)
            if row.status == "DETECTED":
                refresh_attack_snapshot(rt, db, row, sc)
    return {"attributed": attr}


def run(rt: Runtime, scenario_id: str, req: ScenarioRunRequest) -> dict:
    sc = _scenario(rt, scenario_id)
    fixture = rt.settings.is_fixture
    if not fixture and not (req.operation_token and req.approved_by and req.acknowledge):
        raise bad_request("approval_required", "Live Firebase mode requires an authorized preview token, approved_by and acknowledge")
    with rt.exclusive("scenario_workspace.run"):
        if not fixture and not rt.settings.dry_run:
            pre = scenario_service.live_preconditions(rt, sc)
            failed = [c for c in pre if c["status"] != "PASS"]
            if failed:
                raise ServiceError(412, "preconditions_failed", "live scenario activation blocked: " + "; ".join(c["detail"] for c in failed),
                                   {"preconditions": pre, "changes_made": False})
        env = rt.environment(fresh=True)
        if (not fixture and not rt.settings.dry_run
                and (env.guardrail_visibility not in ("complete", "standalone_no_org") or env.authorization_uncertainty())):
            raise ServiceError(412, "authorization_guardrails_unknown",
                               "Live scenario activation is blocked because authorization guardrails are not fully known.",
                               {"guardrail_visibility": env.guardrail_visibility,
                                "authorization_uncertainty": env.authorization_uncertainty(), "changes_made": False})
        if fixture:
            plan = stage_prepare_plan(rt, scenario_id, env)
        else:
            from .lab_reset import known_sessions, load_frozen, ops_digest

            with session_scope() as db:
                prev = _active_row(db, rt.settings.environment_id)
                prev_run = prev.run_id if prev else None
            sessions = known_sessions(environment_id=rt.settings.environment_id)
            ops, frozen = load_frozen("scenario_activation", scenario_id, req.operation_token, env, sessions,
                                      {"previous_run": prev_run, "scenario": scenario_id, "project_id": rt.lab.project_id}, req.approved_by)
            n = frozen["restore_count"]
            setup_now = [ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]]
            if ops_digest(ops[n:]) != frozen["setup_digest"] or ops_digest(setup_now) != frozen["setup_digest"]:
                raise conflict("stale_preview", "the scenario setup definition changed since preview; preview again")
            plan = {"restore": ops[:n], "setup": ops[n:], "sessions": sessions, "previous_run": prev_run, "digest": frozen["op_digest"]}
        prev_id = plan["previous_run"]
        if not fixture and rt.settings.dry_run:
            return {"scenario_id": scenario_id, "mode": "firebase", "status": "DRY_RUN", "dry_run": True, "changes_made": False,
                    "run_id": None, "run": None,
                    "planned_restoration": [describe_op(o, env) for o in plan["restore"]],
                    "planned_setup": [describe_op(o, env) for o in plan["setup"]],
                    "setup_results": rt.adapter.apply_changes(plan["setup"], dry_run=True), "baseline_restoration": [],
                    "preconditions": scenario_service.live_preconditions(rt, sc),
                    "note": "Dry run (AEGIS_DRY_RUN=true): operations previewed only; no Firebase Spark state was changed."}
        restored = stage_restore_baseline(rt, env, plan["restore"], req.approved_by,
                                          automatic=f"baseline restoration before activating {scenario_id}")
        if plan["restore"] and not results_match_operations(plan["restore"], restored):
            mark_recovery("activation", "baseline restoration failed before activating " + scenario_id)
            raise conflict("baseline_restoration_failed", "baseline restoration failed; the next scenario was not applied",
                           {"results": restored})
        try:
            env, check = stage_verify_baseline(rt, env, plan["sessions"])
        except Exception as exc:  # noqa: BLE001
            mark_recovery("activation", f"post-restoration discovery/verification failed: {type(exc).__name__}: {exc}")
            raise conflict("baseline_unverifiable", "the restored baseline could not be discovered/verified; the scenario was not applied",
                           {"error": str(exc)}) from exc
        if not check["baseline_verified"]:
            mark_recovery("activation", "baseline could not be verified before activating " + scenario_id)
            raise conflict("baseline_required", "the lab could not be verified at the baseline; the scenario was not applied",
                           {"differences": check["residual_differences"], "warnings": check["warnings"],
                            "known_sessions_contained": check["known_sessions_contained"]})
        stage_archive_previous_run(rt, prev_id, env, scenario_id)
        out = stage_activate_scenario(rt, scenario_id, req, env=env, plan=plan, check=check, restored=restored, prev_id=prev_id)
        if out["run"]["status"] == "WAITING_FOR_EVIDENCE":
            try:
                out["run"] = stage_capture_attack_state(rt, scenario_id, out["run_id"])
            except Exception as exc:  # noqa: BLE001
                log.warning("configured attack snapshot unavailable for run %s: %s", out["run_id"], exc)
                with session_scope() as db:
                    row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == out["run_id"])).one()
                    d = _details(row)
                    d.setdefault("notes", []).append("Configured attack snapshot unavailable: " + str(exc)[:300])
                    _set_details(row, d)
                    out["run"] = run_dict(row)
        return out


# ------------------------------------------------------------------------------------------------- analyze / simulate
def _need_incident(row: ScenarioRunRow) -> int:
    if row.incident_id is None:
        raise conflict("no_evidence", "no detection is attributed to this run yet (WAITING_FOR_EVIDENCE)")
    return row.incident_id


def analyze(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    with rt.exclusive("scenario_workspace.analyze"):
        with session_scope() as db:
            row = _require_active(db, scenario_id, run_id)
            if row.status == "WAITING_FOR_EVIDENCE":
                attribute(db, row, sc)
            iid = _need_incident(row)
            if "ANALYZED" not in TRANSITIONS.get(row.status, set()):
                raise conflict("invalid_transition", f"cannot analyze in status {row.status}")
            rid = row.run_id
        out = inc.analyze(rt, iid)
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            _invalidate_approval(db, row, "analysis re-run")
            row.simulation_id = None
            _move(row, "ANALYZED")
            _capture_attack(rt, db, row, sc)
        return {**out, "scenario_id": scenario_id, "run_id": rid}


def _strategy_rows(db, row: ScenarioRunRow) -> list[dict]:
    incident = db.get(IncidentRow, row.incident_id)
    sim = json.loads(incident.analysis_json or "{}").get("simulation") or {}
    out = []
    for i in sim.get("row_ids", []):
        r = db.get(SimulationRow, i)
        if r is not None:
            out.append({**json.loads(r.result_json), "row_id": r.id})
    return out


def _service_diff(before: list[dict], after: list[dict]) -> list[dict]:
    b = {s["id"]: s for s in before or []}
    return [{"id": s["id"], "name": s["name"], "before": (b.get(s["id"]) or {}).get("operational_status"),
             "after": s.get("operational_status"), "changed": (b.get(s["id"]) or {}).get("operational_status") != s.get("operational_status")}
            for s in after or []]


def _strategy_result(r: dict, before_graph: dict | None, services_before: list[dict]) -> dict:
    predicted = r.get("predicted_graph")
    diff = graph_diff(before_graph, predicted, ops=r.get("ops"), evidence_quality="predicted",
                      before_analysis={"reachable_critical": r.get("critical_before") or [], "unknown_critical": []},
                      after_analysis={"reachable_critical": r.get("critical_after") or [], "unknown_critical": r.get("unknown_critical_after") or []}) if predicted else None
    sim_only = bool(r.get("simulation_only")) or r["strategy_id"] in SIMULATION_ONLY
    eligible = r["applicable"] and not sim_only and not r.get("unsafe") and r.get("score") is not None
    return {
        "strategy_id": r["strategy_id"], "type": r["type"], "title": r["title"], "explanation": r.get("explanation"),
        "applicability": {"applicable": r["applicable"], "reason": r.get("inapplicable_reason") or None},
        "execution_eligibility": {"eligible": eligible, "reason": None if eligible else (
            "simulation-only baseline (never executed)" if sim_only else r.get("inapplicable_reason") or
            ("introduces new exposure" if r.get("unsafe") else "no scored outcome"))},
        "simulation_only": sim_only, "recommended": r.get("recommended", False),
        "planned_changes": r.get("planned_changes", []), "op_digest": _digest(r.get("ops", [])),
        "risk_reduction": r.get("risk_reduction"), "disruption": r.get("disruption"), "score": r.get("score"),
        "critical_before": r.get("critical_before"), "critical_after": r.get("critical_after"),
        "residual_paths": r.get("residual_paths", []), "removed_paths": r.get("attack_paths_removed", []),
        "unknown_outcomes": r.get("unknown_critical_after", []), "complete_containment": r.get("complete_containment"),
        "safety_warnings": r.get("safety_warnings", []),
        "services_after": r.get("services", []), "service_diff": _service_diff(services_before, r.get("services", [])),
        "predicted_graph": predicted, "graph_diff": diff, "after_revision": r.get("after_revision"),
        "diff_overlay": diff_overlay(before_graph, predicted, diff) if predicted else None,
    }


def simulate(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    with rt.exclusive("scenario_workspace.simulate"):
        with session_scope() as db:
            row = _require_active(db, scenario_id, run_id)
            iid = _need_incident(row)
            if "SIMULATED" not in TRANSITIONS.get(row.status, set()):
                raise conflict("invalid_transition", f"cannot simulate in status {row.status}; analyze first")
            rid = row.run_id
        out = inc.simulate(rt, iid)
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            _invalidate_approval(db, row, "simulation re-run")
            row.simulation_id = out["simulation_id"]
            _stamp(db, SimulationRow, [s["id"] for s in out["strategies"]], row)
            incident = db.get(IncidentRow, iid)
            analysis = json.loads(incident.analysis_json)
            env = rt.environment()
            src_id = _snapshot(db, row, "simulation_source", analysis["attack_graph"], out["environment_revision"],
                               simulation_id=row.simulation_id, evaluation_timestamp=out.get("evaluation_timestamp"),
                               analysis=_analysis_digest(analysis.get("attack")), incident=incident)
            d = _details(row)
            d.setdefault("simulations", {})[row.simulation_id] = {
                "scenario_id": row.scenario_id, "run_id": row.run_id, "simulation_id": row.simulation_id, "source_snapshot_id": src_id,
                "environment_revision": out["environment_revision"], "evidence_revision": evidence_revision(incident),
                "threat_context_revision": threat_context_revision(incident), "dependency_revision": dependency_revision(env),
                "affected_identity": incident.affected_identity, "evaluation_timestamp": out.get("evaluation_timestamp"),
                "sessions": [[x["session"], x["active"]] for x in session_context(incident)],
                "observed_usage_considered": True, "created_at": utcnow().isoformat()}
            _set_details(row, d)
            _snapshot(db, row, "attack", analysis["attack_graph"], out["environment_revision"], analysis=_analysis_digest(analysis.get("attack")),
                      incident=incident)
            _move(row, "SIMULATED")
    return strategies(rt, scenario_id)


def strategies(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        row = _resolve_read(db, scenario_id, run_id, rt.settings.environment_id)
        if row is None or not row.simulation_id:
            raise not_found(f"simulation for scenario {scenario_id}")
        incident = db.get(IncidentRow, row.incident_id)
        sim = json.loads(incident.analysis_json)["simulation"]
        src = _latest_snapshot(db, row.run_id, "simulation_source")
        before_graph = json.loads(src.graph_json) if src else None
        results = [_strategy_result(r, before_graph, sim.get("services_before")) for r in _strategy_rows(db, row)]
        return {"scenario_id": scenario_id, "run_id": row.run_id, "simulation_id": row.simulation_id,
                "environment_revision": sim["environment_revision"], "evaluation_timestamp": sim.get("evaluation_timestamp"),
                "simulation_evidence_revision": (simulation_context(db, row) or {}).get("evidence_revision"),
                "current_evidence_revision": evidence_revision(incident),
                "simulation_threat_context_revision": (simulation_context(db, row) or {}).get("threat_context_revision"),
                "current_threat_context_revision": threat_context_revision(incident), "services_before": sim.get("services_before"),
                "before_graph": before_graph, "strategy_results": results, "recommendation": sim["recommendation"],
                "formula": {"R": "(A0 - A1) / A0", "D": "weighted disruption of legitimate services", "S": "0.7(1 - R) + 0.3D"},
                "validity": (validity := (evaluate_simulation_validity(rt, db, row) if row.active else
                                          {"valid": False, "stale": False, "stale_reasons": ["run_not_active"], "execution_eligible": False})),
                "stale": bool(validity.get("stale")), "historical": not row.active, "context": simulation_context(db, row)}


# ------------------------------------------------------------------------------------------------- approve / remediate
def approve(rt: Runtime, scenario_id: str, body: dict) -> dict:
    for f in ("run_id", "simulation_id", "strategy_id"):
        if not body.get(f):
            raise bad_request("binding_required", f"{f} is required to approve")
    with rt.exclusive("scenario_workspace.approve"):
        with session_scope() as db:
            row = _require_active(db, scenario_id, body["run_id"])
            if row.simulation_id != body["simulation_id"]:
                raise conflict("stale_simulation", "simulation_id is not the current simulation of this run; re-load strategies",
                               {"current_simulation_id": row.simulation_id})
            if body["strategy_id"] in SIMULATION_ONLY:
                raise conflict("not_executable", "the stop-application-clients baseline is simulation-only and cannot be approved")
            if "APPROVED" not in TRANSITIONS.get(row.status, set()):
                raise conflict("invalid_transition", f"cannot approve in status {row.status}")
            validity = evaluate_simulation_validity(rt, db, row, rt.environment(fresh=True))
            if validity["stale"]:
                raise conflict("stale_simulation", f"simulation is stale ({', '.join(validity['stale_reasons'])}); {validity['next_action']}",
                               {"validity": {k: validity[k] for k in ("stale_reasons", "original", "current", "next_action")}})
            ctx = simulation_context(db, row)
            iid = row.incident_id
        out = inc.approve(rt, iid, ApproveRequest(strategy_id=body["strategy_id"], approved_by=body.get("approved_by") or "",
                                                  acknowledge=bool(body.get("acknowledge"))))
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == body["run_id"])).one()
            action = db.get(ActionRow, out["id"])
            _stamp(db, ActionRow, [action.id], row)
            planned = json.loads(action.planned_changes_json)
            binding = {"scenario_id": scenario_id, "run_id": row.run_id, "simulation_id": row.simulation_id,
                       "strategy_id": body["strategy_id"], "environment_revision": action.environment_revision,
                       "evidence_revision": ctx["evidence_revision"],  # the revision the simulation was computed on
                       "expiry": inc._iso(action.approval_expires_at), "op_digest": _digest(planned["ops"])}
            d = _details(row)
            if d.get("approval"):
                d.setdefault("approval_history", []).append({**d["approval"], "valid": False, "invalidated_reason": "re-approved"})
            d["approval"] = {**binding, "action_id": action.id, "approved_by": action.approved_by, "valid": True,
                             "approved_at": utcnow().isoformat()}
            _set_details(row, d)
            _move(row, "APPROVED")
        return {**out, "binding": binding}


BINDING_FIELDS = ("scenario_id", "run_id", "simulation_id", "strategy_id", "environment_revision", "evidence_revision",
                  "expiry", "op_digest")


def remediate(rt: Runtime, scenario_id: str, body: dict) -> dict:
    binding = body.get("binding") or {}
    if not body.get("approval_token") or not body.get("action_id"):
        raise bad_request("approval_required", "action_id and approval_token are required")
    with rt.exclusive("scenario_workspace.remediate"):
        fail = None
        with session_scope() as db:
            row = _require_active(db, scenario_id, binding.get("run_id"))
            if row.archived or not row.active:
                raise conflict("run_archived", "the run is archived; execution is blocked")
            approval = _details(row).get("approval")
            if approval and approval["action_id"] == body["action_id"] and row.status in ("REMEDIATING", "REMEDIATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED"):
                raise conflict("duplicate_execution", f"action {body['action_id']} was already executed (run status {row.status})")
            if not approval or not approval.get("valid") or approval["action_id"] != body["action_id"]:
                raise conflict("approval_invalid", "no valid approval for this action in the active run; approve again")
            mismatched = [f for f in BINDING_FIELDS if binding.get(f) != approval.get(f)]
            if mismatched:
                raise conflict("binding_mismatch", f"approval binding differs in {', '.join(mismatched)}", {"fields": mismatched})
            if approval["strategy_id"] in SIMULATION_ONLY:
                raise conflict("not_executable", "simulation-only strategy cannot be executed")
            rid = row.run_id
            if row.status != "APPROVED":
                raise conflict("duplicate_execution", f"approval {approval['action_id']} was already used (run status {row.status})")
            action = db.get(ActionRow, approval["action_id"])
            validity = evaluate_simulation_validity(rt, db, row, rt.environment(fresh=True))
            if action is None or as_utc(action.approval_expires_at) < utcnow() or as_utc(inc.parse_time(approval["expiry"])) < utcnow():
                if action is not None and action.approval_status == "APPROVED":
                    action.approval_status = "EXPIRED"
                fail = ("approval expired", ServiceError(403, "approval_expired", "approval has expired; re-approve"))
            elif validity["stale"]:
                fail = ("stale: " + ", ".join(validity["stale_reasons"]),
                        conflict("stale_evidence" if "evidence_changed" in validity["stale_reasons"] else "stale_simulation",
                                 f"simulation is stale ({', '.join(validity['stale_reasons'])}); {validity['next_action']} and re-approve",
                                 {"stale_reasons": validity["stale_reasons"]}))
            else:
                _move(row, "REMEDIATING")
                iid = row.incident_id
        if fail:
            _invalidate_and_raise(rid, *fail)  # persisted in its own transaction, then raised
        try:
            result = inc.remediate(rt, iid, RemediateRequest(action_id=body["action_id"], approval_token=body["approval_token"]))
        except ServiceError:
            with session_scope() as db:
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
                _invalidate_approval(db, row, "execution aborted")
                _move(row, "SIMULATED")
            raise
        except Exception as exc:  # noqa: BLE001 - never leave the run REMEDIATING
            with session_scope() as db:
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
                d = _details(row)
                d["recovery"] = {"required": True, "at": utcnow().isoformat(), "operation": "remediation",
                                 "reason": f"{type(exc).__name__}: {exc}",
                                 "next_action": "re-discover the environment, verify, then roll back or reset the lab"}
                _set_details(row, d)
                _move(row, "FAILED")
            raise
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            d = _details(row)
            d["execution"] = result
            _set_details(row, d)
            st = result["status"]
            if st == "SUCCEEDED":
                _move(row, "REMEDIATED")
            elif st == "DRY_RUN":
                _move(row, "APPROVED")  # a dry run changed nothing: never REMEDIATED
            else:
                d["recovery"] = {"required": True, "at": utcnow().isoformat(), "operation": "remediation", "reason": f"execution {st}",
                                 "completed_changes": result.get("completed_changes"),
                                 "next_action": "verify to measure the actual state, then roll back or reset the lab"}
                _set_details(row, d)
                _move(row, "FAILED")
        return {**result, "run_status": run_status(rid)}


def run_status(run_id: str) -> str | None:
    with session_scope() as db:
        row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
        return row.status if row else None


# ------------------------------------------------------------------------------------------------- verify / rollback
def verify(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    with rt.exclusive("scenario_workspace.verify"):
        with session_scope() as db:
            row = _require_active(db, scenario_id, run_id)
            if row.status not in ("REMEDIATED", "VERIFIED", "PARTIALLY_CONTAINED", "FAILED"):
                raise conflict("not_remediated", f"nothing executed to verify (status {row.status})")
            approval = _details(row).get("approval") or {}
            iid, rid = _need_incident(row), row.run_id
        out = inc.verify(rt, iid, VerifyRequest(action_id=approval.get("action_id")))
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            _stamp(db, VerificationRow, [out["id"]], row)
            sec = out["security_status"]
            target = {"PASS": "VERIFIED", "FAIL": "PARTIALLY_CONTAINED" if out["incident_status"] == "PARTIALLY_CONTAINED"
                      else "FAILED"}.get(sec)
            if target and target in TRANSITIONS.get(row.status, set()):
                _move(row, target)
            env = rt.environment()
            g, res = _attack_graph(env, _ctx_for(sc, db.get(IncidentRow, iid)))
            _snapshot(db, row, "actual", g, environment_revision(env), verification_id=out["id"], analysis=_analysis_digest(res), env=env,
                      security_status=sec, availability_status=out["availability_status"])
            out["run_status"] = row.status
        return out


def rollback(rt: Runtime, scenario_id: str, body: dict, preview_only: bool) -> dict:
    from ..models import LabWorkflowReservationRow
    from . import lab_controller, report_service

    sc = _scenario(rt, scenario_id)
    env_id = rt.settings.environment_id
    if preview_only:
        return _rollback_locked(rt, sc, scenario_id, body, True, None)
    if not rt.settings.is_fixture and rt.settings.dry_run:
        raise conflict("dry_run_blocked", "AEGIS_DRY_RUN=true fails closed in Live Firebase mode.")
    import secrets as _secrets
    rb_id = f"rb-{_secrets.token_hex(8)}"
    with session_scope() as db:
        # Same ownership contract as workflows and resets: eligibility matrix, then the exclusive reservation (a free
        # mutation lock never lets a rollback bypass an active workflow reservation), then the short mutation lock.
        lab_controller.assert_operation_eligible(db, env_id, rt, "rollback")
        token = lab_controller.acquire_workflow_reservation(db, env_id, "rollback", rb_id, scenario_id=scenario_id,
                                                            holder_id="scenario-rollback")
    try:
        with lab_controller.short_mutation_lock(rt, "rollback", rb_id, "rollback", fencing_token=token):
            return _rollback_locked(rt, sc, scenario_id, body, False,
                                    {"owner_kind": "rollback", "owner_id": rb_id, "fencing_token": token})
    finally:
        with session_scope() as db:
            lab_controller.release_workflow_reservation(db, env_id, rb_id, fencing_token=token)


def _rollback_locked(rt: Runtime, sc: dict, scenario_id: str, body: dict, preview_only: bool, ownership: dict | None) -> dict:
    from . import lab_controller, report_service

    env_id = rt.settings.environment_id
    with rt.exclusive("scenario_workspace.rollback"):
        with session_scope() as db:
            row = _require_active(db, scenario_id, body.get("run_id"), env_id)
            d = _details(row)
            action_id = (d.get("approval") or {}).get("action_id") or (d.get("execution") or {}).get("action_id")
            if action_id is None:
                hist = [a for a in d.get("approval_history", []) if a.get("action_id")]
                action_id = hist[-1]["action_id"] if hist else None
            if action_id is None or not d.get("execution"):
                raise conflict("not_rollbackable", "no executed remediation to roll back in this run")
            if "ROLLED_BACK" not in TRANSITIONS.get(row.status, set()):
                raise conflict("invalid_transition", f"cannot roll back in status {row.status}")
            iid, rid = row.incident_id, row.run_id
        req = RollbackRequest(action_id=action_id, preview_only=preview_only, operation_token=body.get("operation_token"),
                              approved_by=body.get("approved_by"), acknowledge=bool(body.get("acknowledge")))
        out = inc.rollback(rt, iid, req, ownership={**ownership, "run_id": rid} if ownership else None)
        if not preview_only and out.get("status") not in ("SUCCEEDED", "DRY_RUN"):
            mark_recovery("rollback", f"rollback {out.get('status')}", env_id, run_id=rid)
            with session_scope() as db:
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.run_id == rid)).one()
                d = _details(row)
                d["recovery"] = {"required": True, "at": utcnow().isoformat(), "operation": "rollback", "reason": f"rollback {out.get('status')}",
                                 "results": out.get("results"), "next_action": "verify the residual configuration, then reset the lab"}
                _set_details(row, d)
        if preview_only or out.get("status") != "SUCCEEDED":
            return {**out, "scenario_id": scenario_id, "run_id": rid}
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.environment_id == env_id, ScenarioRunRow.run_id == rid)).one()
            _invalidate_approval(db, row, "rolled back")
            row.simulation_id = None  # the simulation no longer describes the current configuration
            d = _details(row)
            rb_entry = {"at": utcnow().isoformat(), "operations": out["operations"], "warnings": out["warnings"]}
            d["rollback"] = rb_entry
            _set_details(row, d)
            _move(row, "ROLLED_BACK")
            env = rt.environment()
            g, res = _attack_graph(env, _ctx_for(sc, db.get(IncidentRow, iid)))
            _snapshot(db, row, "rolled_back", g, environment_revision(env), analysis=_analysis_digest(res), env=env)
            report_service.append_supplement(db, environment_id=env_id, kind="rollback", payload=rb_entry, workflow_id=row.workflow_id, run_id=rid)
            lab_controller.bump_context_revision(db, env_id)
            out["run_status"] = row.status
        return {**out, "scenario_id": scenario_id, "run_id": rid}


def on_reset(
    rt: Runtime,
    env_after,
    baseline_verified: bool,
    reason: str = "lab reset",
    *,
    archive_run: bool | None = None,
) -> dict | None:
    """Archive the active run independently of whether baseline verification passed."""
    should_archive = baseline_verified if archive_run is None else archive_run
    if not should_archive:
        return None
    with session_scope() as db:
        row = _active_row(db, rt.settings.environment_id)
        if row is None:
            return None
        d = _details(row)
        d["baseline_verified_at_reset"] = bool(baseline_verified)
        _set_details(row, d)
        archive(rt, db, row, reason=reason, env=env_after)
        d = _details(row)
        return {"archived_run": row.run_id, "scenario_id": row.scenario_id,
                "baseline_verified": bool(baseline_verified),
                "downstream_sessions": d.get("downstream_sessions", [])}


# ------------------------------------------------------------------------------------------------- report
REPORT_SECTIONS = ("scenario", "run_lifecycle", "environment_baseline", "detection_evidence", "threat_indicators",
                   "mitre_attack", "attack_paths", "blast_radius", "simulation", "recommendation", "approval",
                   "remediation", "verification", "rollback_reset", "limitations_safety")


def build_report(rt: Runtime, db, row: ScenarioRunRow) -> dict:
    sc = _registry(rt).get(row.scenario_id) or {}
    d = _details(row)
    base = None
    if row.incident_id:
        base = inc.incident_report(rt, row.incident_id)
    base = base or {}
    snaps = {s.stage: s for s in db.scalars(select(ScenarioSnapshotRow).where(ScenarioSnapshotRow.run_id == row.run_id)
                                            .order_by(ScenarioSnapshotRow.id)).all()}
    counts = {k: {"nodes": len(json.loads(v.graph_json)["nodes"]), "edges": len(json.loads(v.graph_json)["edges"]),
                  "environment_revision": v.environment_revision, "captured_at": inc._iso(v.created_at)} for k, v in snaps.items()}
    sections = {
        "scenario": {"id": row.scenario_id, "number": sc.get("number"), "title": sc.get("title"),
                     "description": sc.get("description"), "expected_result": sc.get("expected_result")},
        "run_lifecycle": run_dict(row),
        "environment_baseline": {"baseline_revision": row.baseline_revision, "baseline_restored": d.get("baseline_restored", []),
                                 "graph_snapshots": counts},
        "detection_evidence": {"incident_id": row.incident_id, "threat_overview": base.get("threat_overview"),
                               "affected_identity": base.get("affected_identity"), "observed_actors": base.get("observed_actors"),
                               "timeline": base.get("observed_evidence"), "related_incident_ids": d.get("related_incident_ids", [])},
        "threat_indicators": base.get("threat_indicators"),
        "mitre_attack": base.get("mitre_attack"),
        "attack_paths": base.get("attack_paths"),
        "blast_radius": base.get("critical_resource_exposure"),
        "simulation": {"simulation_id": row.simulation_id, "strategies_compared": base.get("strategies_compared")},
        "recommendation": base.get("recommendation"),
        "approval": {"current": {k: v for k, v in (d.get("approval") or {}).items() if k != "approval_token"} or None,
                     "history": d.get("approval_history", []), "human_approval": base.get("human_approval")},
        "remediation": d.get("execution") or base.get("remediation_result"),
        "verification": {"result": base.get("verification"), "predicted_vs_actual": base.get("predicted_vs_actual_disruption"),
                         "residual_risk": base.get("residual_risk")},
        "rollback_reset": {"rollback": d.get("rollback"), "archive_reason": d.get("archive_reason"),
                           "ended_at": d.get("ended_at"), "downstream_sessions": d.get("downstream_sessions", [])},
        "limitations_safety": {"limitations": base.get("limitations"), "mode": row.mode,
                               "report_type": "SIMULATED (fixture mode)" if row.mode == "fixture" else "LIVE FIREBASE SPARK",
                               "conclusion": base.get("conclusion") or f"Run is in status {row.status}."},
    }
    report = {"project": rt.settings.app_name, "scenario_id": row.scenario_id, "run_id": row.run_id,
              "report_type": sections["limitations_safety"]["report_type"], "generated_at": utcnow().isoformat(),
              "final": row.archived, "section_order": list(REPORT_SECTIONS), "sections": sections}
    report["content_digest"] = _digest(sections)
    return report


def report(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        row = _resolve_read(db, scenario_id, run_id, rt.settings.environment_id)
        if row is None:
            raise not_found(f"no run of scenario {scenario_id}")
        d = _details(row)
        frozen = d.get("frozen_report")
        supplements = d.get("late_evidence", [])
        if row.archived and frozen:
            return {**frozen, "immutable": True, "supplements": supplements}
        live = {**build_report(rt, db, row), "immutable": False, "supplements": supplements}
        if row.archived:  # the freeze failed at archival: never pass a regenerated report off as the immutable one
            live.update(freeze_failed=True, warning="The immutable report could not be frozen at archival; this is a regenerated view.")
        return live


def render_report_html(rep: dict) -> str:
    """Structured, print-friendly report (tables, not JSON dumps). Unavailable data is stated as such, never invented."""
    from html import escape as _esc

    def e(v):
        return _esc("" if v is None else str(v))

    S = rep["sections"]
    na = "<p class='na'>Not available for this run.</p>"

    def pct(v):
        return "n/a" if v is None else f"{round(v * 100)}%"

    def table(head, rows):
        if not rows:
            return na
        return ("<table><thead><tr>" + "".join(f"<th>{e(h)}</th>" for h in head) + "</tr></thead><tbody>"
                + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows) + "</tbody></table>")

    def kv(pairs):
        return "<dl>" + "".join(f"<dt>{e(k)}</dt><dd>{v if v not in (None, '') else '—'}</dd>" for k, v in pairs) + "</dl>"

    sc, life, det = S.get("scenario") or {}, S.get("run_lifecycle") or {}, S.get("detection_evidence") or {}
    blast, ver = S.get("blast_radius") or {}, (S.get("verification") or {}).get("result")
    rem, appr = S.get("remediation"), S.get("approval") or {}
    strategies = (S.get("simulation") or {}).get("strategies_compared") or []
    rec = S.get("recommendation") or {}
    threat = det.get("threat_overview") or {}
    raw_services = (ver or {}).get("services")
    if isinstance(raw_services, dict):
        svc_rows = [{"name": k, **(v if isinstance(v, dict) else {"status": str(v)})} for k, v in raw_services.items()]
    elif isinstance(raw_services, list):
        svc_rows = raw_services
    else:
        svc_rows = []
    ver_checks = (
        ((ver or {}).get("security_checks") or (ver or {}).get("security_probes") or [])
        + ((ver or {}).get("service_checks") or (ver or {}).get("service_probes") or [])
    )
    sections = [
        ("Executive summary", kv([("Conclusion", e((S.get("limitations_safety") or {}).get("conclusion") or "")),
                                  ("Lifecycle", e(life.get("status"))), ("Severity", e(threat.get("severity") or "—")),
                                  ("Critical exposure", f"{len(blast.get('reachable') or [])} before → "
                                                        f"{len(ver.get('critical_assets_still_reachable') or []) if ver else '—'} verified after"),
                                  ("Security objective", e(ver.get("security_objective") or ver.get("security_status")) if ver else "not verified"),
                                  ("Availability", e(ver.get("availability_status") or ver.get("service_objective")) if ver else "not verified")])),
        ("Scenario details", kv([("Scenario", e(f"{sc.get('number')} · {sc.get('title')}")), ("Description", e(sc.get("description") or "")),
                                 ("Expected result", e(sc.get("expected_result") or "")), ("Run", f"<code>{e(rep.get('run_id'))}</code>"),
                                 ("Mode", e(rep.get("report_type", "")))])),
        ("Threat evidence timeline", table(["Time", "Service", "Operation", "Actor", "Targets", "Outcome", "Source"],
                                           [[f"<code>{e(t.get('time'))}</code>", e(t.get("service")), f"<code>{e(t.get('event_name'))}</code>",
                                             f"<code>{e(t.get('actor'))}</code>", e(", ".join(t.get("targets") or [])), e(t.get("outcome")),
                                             e(t.get("data_source"))] for t in det.get("timeline") or []])),
        ("Indicators and ATT&CK mapping", table(["Rule", "Category", "Description"], [[f"<code>{e(i.get('rule'))}</code>", e(i.get("category")),
                                                                                        e(i.get("description"))] for i in S.get("threat_indicators") or []])
         + table(["Technique", "Name", "Basis", "Justification"], [[f"<code>{e(m.get('id', ''))}</code>", e(m.get("name", "")), e(m.get("basis", "")),
                                                                     e(m.get("justification", ""))] for m in S.get("mitre_attack") or []])),
        ("Attack paths", table(["Path", "Status", "Evidence"], [[e(" → ".join(p.get("path") or [])), e(p.get("status")),
                                                                 e(", ".join(map(str, p.get("evidence") or [])) if isinstance(p.get("evidence"), list) else p.get("evidence"))]
                                                                for p in S.get("attack_paths") or []])),
        ("Critical exposure before and after", kv([("Before (modelled)", e(", ".join(blast.get("reachable") or []) or "none")),
                                                   ("Unknown", e(", ".join(blast.get("unknown") or []) or "none")),
                                                   ("After (verified)", e(", ".join(ver.get("critical_assets_still_reachable") or []) or "none") if ver else "not verified")])),
        ("Strategy comparison", table(["Strategy", "Applicable", "Risk reduction", "Disruption", "Cost S", "Remaining critical", "Recommended"],
                                      [[e(x.get("strategy")), "yes" if x.get("applicable") else "no", pct(x.get("risk_reduction")), pct(x.get("disruption")),
                                        "—" if x.get("score") is None else f"{x['score']:.2f}", e(", ".join(x.get("remaining_critical") or []) or "none"),
                                        "★" if x.get("recommended") else ""] for x in strategies])),
        ("Recommendation", f"<p>{e(rec.get('explanation') or '')}</p>" if rec else na),
        ("Approved operation", kv([("Approved by", e((appr.get('human_approval') or {}).get('approved_by') or '—')),
                                   ("Strategy", e((appr.get("current") or {}).get("strategy_id") or "—")),
                                   ("Operation digest", f"<code>{e((appr.get('current') or {}).get('op_digest') or '—')}</code>"),
                                   ("Environment revision", f"<code>{e((appr.get('current') or {}).get('environment_revision') or '—')}</code>")])),
        ("Remediation result", kv([("Status", e(rem.get("status"))), ("Mode", e(rem.get("mode"))),
                                   ("Completed changes", str(len(rem.get("completed_changes") or []))), ("Snapshot", f"<code>{e(rem.get('snapshot_reference'))}</code>"),
                                   ("Error", e(rem.get("error") or ""))]) if rem else na),
        ("Verification", (kv([("Security objective", e(ver.get("security_objective") or ver.get("security_status"))),
                              ("Availability", e(ver.get("availability_status") or ver.get("service_objective"))),
                              ("Prediction agreement", e(ver.get("prediction_matched"))), ("Confidence", e(ver.get("verification_confidence")))])
                          + table(["Check", "Status", "Detail"], [[e(c.get("label")), e(c.get("status")), e(c.get("detail") or "")]
                                                                   for c in ver_checks])) if ver else na),
        ("Service impact", table(["Service", "Status", "Criticality", "Detail"], [[e(x.get("name")), e(x.get("status")), e(x.get("criticality", "—")),
                                                                                  e(x.get("detail") or "")] for x in svc_rows])
         + (f"<p>Disruption: predicted {pct(ver.get('predicted_disruption'))}, actual {pct(ver.get('actual_disruption'))}. {e(ver.get('note') or '')}</p>" if ver else "")),
        ("Residual risk", f"<p>{e(', '.join((S.get('verification') or {}).get('residual_risk') or []) or 'No modelled critical exposure remains.') if ver else 'Not verified.'}</p>"),
        ("Limitations", "<ul>" + "".join(f"<li>{e(x)}</li>" for x in ((S.get("limitations_safety") or {}).get("limitations") or [])) + "</ul>"),
        ("Audit metadata", kv([("Report digest", f"<code>{e(rep.get('content_digest'))}</code>"), ("Generated", e(rep.get("generated_at"))),
                               ("Immutable", "yes (frozen at archival)" if rep.get("final") else "no (run still active)"),
                               ("Stage times", e(", ".join(f"{k} {v}" for k, v in (life.get("stage_times") or {}).items()))),
                               ("Archive reason", e((S.get("rollback_reset") or {}).get("archive_reason") or "—"))])),
    ]
    css = ("@page{margin:18mm}body{font:13px/1.55 Inter,'Segoe UI',system-ui,sans-serif;color:#15161a;max-width:900px;margin:32px auto;padding:0 24px}"
           "h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px;padding-bottom:4px;border-bottom:1px solid #d9dae0;break-after:avoid}"
           ".meta{color:#5b5d68;font-size:12px}table{width:100%;border-collapse:collapse;font-size:12px;margin:6px 0;break-inside:auto}"
           "th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e6e7eb;vertical-align:top}th{color:#5b5d68;font-weight:600}"
           "tr{break-inside:avoid}dl{display:grid;grid-template-columns:180px 1fr;gap:4px 12px;margin:6px 0}dt{color:#5b5d68}dd{margin:0}"
           "code{font:11.5px 'Geist Mono',Consolas,monospace;word-break:break-all}.na{color:#7a7c87;font-style:italic}"
           ".badge{display:inline-block;border:1px solid #c9cad3;border-radius:4px;padding:1px 6px;font-size:11px;margin-right:6px}")
    body = "".join(f"<section><h2>{i}. {e(t)}</h2>{c}</section>" for i, (t, c) in enumerate(sections, 1))
    supp = rep.get("supplements") or []
    supp_html = ("<section><h2>Supplement — late evidence</h2>" + table(["Recorded", "Events", "Note"], [[e(x["recorded_at"]), str(len(x["event_ids"])), e(x["note"])] for x in supp])
                 + "</section>") if supp else ""
    return (f"<!doctype html><html><head><meta charset='utf-8'><title>AegisTwin report {e(rep['run_id'])}</title><style>{css}</style></head><body>"
            f"<h1>{e(rep['report_type'])} REPORT — {e(sc.get('title') or rep['scenario_id'])}</h1>"
            f"<p class='meta'><span class='badge'>{'FINAL · immutable' if rep.get('final') else 'ACTIVE · run active'}</span>run <code>{e(rep['run_id'])}</code> · "
            f"generated {e(rep['generated_at'])} · digest <code>{e(rep['content_digest'])}</code></p>{body}{supp_html}</body></html>")
