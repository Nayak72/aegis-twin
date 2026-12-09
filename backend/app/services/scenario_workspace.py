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
from datetime import timedelta

from sqlalchemy import select, update

from ..core.attack_analysis import path_elements
from ..core.changes import apply_ops, describe_op, environment_revision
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
    "REMEDIATING": {"REMEDIATED", "FAILED", "APPROVED", "SIMULATED"},
    "REMEDIATED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "RESET"},
    "VERIFIED": {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK", "RESET"},
    "PARTIALLY_CONTAINED": _REWORK | {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"},
    "FAILED": _REWORK | {"VERIFIED", "PARTIALLY_CONTAINED", "FAILED", "ROLLED_BACK"},
    "ROLLED_BACK": _REWORK,
    "RESET": set(),
}
SIMULATION_ONLY = {"STOP_APPLICATION_CLIENTS", "stop-application-clients"}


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


def evidence_revision(incident: IncidentRow | None) -> str | None:
    if incident is None:
        return None
    ev = json.loads(incident.evidence_json or "{}")
    return _digest({"ids": sorted(ev.get("supporting_event_ids", [])), "evidence": ev.get("evidence", [])})


def run_dict(row: ScenarioRunRow) -> dict:
    d = _details(row)
    return {"run_id": row.run_id, "scenario_id": row.scenario_id, "status": row.status, "active": row.active,
            "archived": row.archived, "mode": row.mode, "incident_id": row.incident_id, "simulation_id": row.simulation_id,
            "baseline_revision": row.baseline_revision, "created_at": inc._iso(row.created_at),
            "updated_at": inc._iso(row.updated_at), "stage_times": d.get("stage_times", {}),
            "related_incident_ids": d.get("related_incident_ids", []), "notes": d.get("notes", [])}


def _active_row(db) -> ScenarioRunRow | None:
    return db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.active.is_(True)).order_by(ScenarioRunRow.id.desc())).first()


def _run_row(db, scenario_id: str, run_id: str | None = None) -> ScenarioRunRow | None:
    q = select(ScenarioRunRow).where(ScenarioRunRow.scenario_id == scenario_id)
    if run_id:
        q = q.where(ScenarioRunRow.run_id == run_id)
    else:
        q = q.where(ScenarioRunRow.active.is_(True))
    return db.scalars(q.order_by(ScenarioRunRow.id.desc())).first()


def _require_active(db, scenario_id: str, run_id: str | None = None) -> ScenarioRunRow:
    row = _run_row(db, scenario_id)
    if row is None:
        raise conflict("scenario_not_active", f"scenario {scenario_id} has no active run; run it first")
    if run_id and row.run_id != run_id:
        raise conflict("run_not_active", f"run {run_id} is not the active run of {scenario_id} (active: {row.run_id})")
    return row


def _snapshot(db, row: ScenarioRunRow, stage: str, graph: dict, revision: str | None, **extra) -> None:
    db.add(ScenarioSnapshotRow(run_id=row.run_id, scenario_id=row.scenario_id, stage=stage, environment_revision=revision,
                               simulation_id=extra.pop("simulation_id", None), strategy_id=extra.pop("strategy_id", None),
                               graph_json=json.dumps(graph, default=str), details_json=json.dumps(extra, default=str)))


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
        db.execute(update(model).where(model.id.in_(ids)).values(scenario_id=row.scenario_id, run_id=row.run_id))


# ------------------------------------------------------------------------------------------------- evidence attribution
def _run_event_ids(db, row: ScenarioRunRow) -> list[int]:
    """Events belonging to this run: tagged with its exercise (recorded runs) or inside its live time window."""
    exercise = f"run-{row.run_id}"
    d = _details(row)
    start = as_utc(row.created_at) - timedelta(seconds=5)
    end = d.get("ended_at")
    q = select(EventRow).where(EventRow.run_id.is_(None))
    out = []
    for ev in db.scalars(q).all():
        data = json.loads(ev.normalized_data_json)
        if data.get("exercise"):
            if data["exercise"] == exercise:
                out.append(ev.id)
            continue
        t = as_utc(ev.event_time)
        if row.mode != "fixture" and t >= start and (end is None or t.isoformat() < end):
            out.append(ev.id)
    return out


def attribute(db, row: ScenarioRunRow) -> None:
    """Attach evidence and incidents to the run. Incidents are matched by their evidence events, never by identity."""
    ev_ids = _run_event_ids(db, row)
    _stamp(db, EventRow, ev_ids, row)
    run_events = set(db.scalars(select(EventRow.event_id).where(EventRow.run_id == row.run_id)).all())
    if not run_events:
        return
    candidates = []
    for incident in db.scalars(select(IncidentRow).where((IncidentRow.run_id.is_(None)) | (IncidentRow.run_id == row.run_id))).all():
        held = set(json.loads(incident.evidence_json or "{}").get("supporting_event_ids", []))
        if held & run_events:
            candidates.append(incident)
    if not candidates:
        return
    _stamp(db, IncidentRow, [c.id for c in candidates], row)
    d = _details(row)
    if row.incident_id is None:
        matching = [c for c in candidates if c.scenario_id == row.scenario_id] or candidates
        primary = sorted(matching, key=lambda c: (-c.severity_score, c.id))[0]
        row.incident_id = primary.id
        if primary.scenario_id != row.scenario_id:
            d.setdefault("notes", []).append(f"detection classified the evidence as {primary.scenario_id or 'unclassified'}")
    # Follow-up / secondary detections stay attached to this run as evidence only (no separate workflow).
    d["related_incident_ids"] = sorted(c.id for c in candidates if c.id != row.incident_id)
    _set_details(row, d)
    if row.status in ("SETTING_UP", "WAITING_FOR_EVIDENCE"):
        _move(row, "DETECTED")


def _capture_attack(rt: Runtime, db, row: ScenarioRunRow, sc: dict) -> None:
    incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
    env = rt.environment()
    analysis = json.loads(incident.analysis_json or "{}") if incident else {}
    if analysis.get("attack_graph"):
        graph, revision = analysis["attack_graph"], analysis.get("analysis_revision")
    else:
        graph, _ = _attack_graph(env, _ctx_for(sc, incident))
        revision = environment_revision(env)
    _snapshot(db, row, "attack", graph, revision)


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
    d["downstream_sessions"] = [{"session": s.id, "role": s.role_id, "issued_to": s.issued_to,
                                 "active": s.active_at(now), "expires_at": s.expires_at.isoformat() if s.expires_at else None}
                                for s in sessions]
    _set_details(row, d)
    if status in TRANSITIONS.get(row.status, set()):
        _move(row, status)
    if env is not None:
        sc = _registry(rt).get(row.scenario_id) or {"affected_identity": ""}
        graph, _ = _attack_graph(env, _ctx_for(sc, incident))
        _snapshot(db, row, "reset", graph, environment_revision(env), reason=reason)
    row.active = False
    row.archived = True
    db.flush()
    try:
        d = _details(row)
        d["frozen_report"] = build_report(rt, db, row)
        _set_details(row, d)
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
            else:
                analysis = json.loads(incident.analysis_json or "{}")
                analysis["attribution"] = "unclassified"
                incident.analysis_json = json.dumps(analysis, default=str)
                unclassified.append(incident.id)
        out = {"migrated_incidents": migrated, "unclassified_incidents": unclassified}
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


def list_scenarios(rt: Runtime) -> list[dict]:
    with session_scope() as db:
        out = []
        for sc in _registry(rt).all():
            active = _run_row(db, sc["id"])
            last = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.scenario_id == sc["id"])
                              .order_by(ScenarioRunRow.id.desc())).first()
            runs = db.scalar(select(ScenarioRunRow.id).where(ScenarioRunRow.scenario_id == sc["id"]).limit(1))
            out.append({**_registry(rt).public(sc), "status": active.status if active else "READY",
                        "active": active is not None, "active_run_id": active.run_id if active else None,
                        "last_run": run_dict(last) if last else None, "has_history": runs is not None,
                        "summary": run_summary(db, last)})
        return out


def active(rt: Runtime) -> dict | None:
    with session_scope() as db:
        row = _active_row(db)
        if row is None:
            return None
        if row.status == "WAITING_FOR_EVIDENCE":
            attribute(db, row)
            if row.status == "DETECTED":
                _capture_attack(rt, db, row, _scenario(rt, row.scenario_id))
        return run_dict(row)


def workspace(rt: Runtime, scenario_id: str) -> dict:
    sc = _scenario(rt, scenario_id)
    with session_scope() as db:
        row = _run_row(db, scenario_id)
        if row is not None and row.status == "WAITING_FOR_EVIDENCE":
            attribute(db, row)
            if row.status == "DETECTED":
                _capture_attack(rt, db, row, sc)
        other = _active_row(db)
        base = {"scenario": _registry(rt).public(sc), "mode": rt.settings.mode,
                "status": row.status if row else "READY", "run": run_dict(row) if row else None,
                "other_active": run_dict(other) if other and other.scenario_id != scenario_id else None,
                "incident": None, "analysis": None, "simulation": None, "approval": None, "execution": None,
                "verification": None, "available_stages": ["baseline", "attack"]}
        if row is None:
            base["attack_preview"] = True
            return base
        stages = {s for s in db.scalars(select(ScenarioSnapshotRow.stage).where(ScenarioSnapshotRow.run_id == row.run_id))}
        d = _details(row)
        incident = db.get(IncidentRow, row.incident_id) if row.incident_id else None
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
                base["simulation"] = {"simulation_id": row.simulation_id, "recommendation": sim["recommendation"],
                                      "environment_revision": sim["environment_revision"], "created_at": sim["created_at"],
                                      "evaluation_timestamp": sim.get("evaluation_timestamp")}
                stages.add("predicted")
            ver = db.scalars(select(VerificationRow).where(VerificationRow.run_id == row.run_id)
                             .order_by(VerificationRow.id.desc())).first()
            base["verification"] = inc.verification_dict(ver) if ver else None
        approval = d.get("approval")
        if approval and row.status != "APPROVED" and approval.get("valid"):
            approval = {**approval, "valid": False, "consumed": True, "invalidated_reason": "executed (approval consumed)"}
        if approval and approval.get("valid"):
            current = rt.revision(fresh=False)
            if current != approval["environment_revision"]:
                approval = {**approval, "valid": False, "invalidated_reason": "environment revision changed since approval"}
            if approval.get("valid") and incident is not None and evidence_revision(incident) != approval["evidence_revision"]:
                approval = {**approval, "valid": False, "invalidated_reason": "new evidence arrived since approval"}
            base["approval"] = {k: v for k, v in approval.items() if k != "approval_token"}
        base["execution"] = d.get("execution")
        base["rollback"] = d.get("rollback")
        base["available_stages"] = [s for s in STAGES if s in stages or s == "baseline"]
        return base


def evidence(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        row = _run_row(db, scenario_id, run_id) if run_id else _run_row(db, scenario_id)
        held = set()
        for i in db.scalars(select(IncidentRow)).all():
            held |= set(json.loads(i.evidence_json or "{}").get("supporting_event_ids", []))
        unclassified = [inc.event_dict(e) for e in db.scalars(select(EventRow).where(EventRow.run_id.is_(None))
                                                             .order_by(EventRow.event_time.desc()).limit(200)).all()
                        if e.event_id not in held]
        out = {"scenario_id": scenario_id, "run_id": row.run_id if row else None, "events": [], "incident": None,
               "related_incidents": [], "unclassified_events": unclassified[:100]}
        if row is None:
            return out
        out["events"] = [inc.event_dict(e) for e in db.scalars(select(EventRow).where(EventRow.run_id == row.run_id)
                                                                .order_by(EventRow.event_time)).all()]
        if row.incident_id:
            i = db.get(IncidentRow, row.incident_id)
            out["incident"] = {k: v for k, v in inc.incident_dict(i).items() if k != "analysis"}
        out["related_incidents"] = [inc.incident_summary(r) for r in
                                    (db.get(IncidentRow, x) for x in _details(row).get("related_incident_ids", [])) if r]
        return out


def history(rt: Runtime, scenario_id: str) -> list[dict]:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        return [run_dict(r) for r in db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.scenario_id == scenario_id)
                                                .order_by(ScenarioRunRow.id.desc())).all()]


# ------------------------------------------------------------------------------------------------- graph
def _graph_payload(sc_id, run_id, stage, graph, revision, captured_at=None, **extra) -> dict:
    return {"scenario_id": sc_id, "run_id": run_id, "stage": stage, "available": graph is not None, "graph": graph,
            "environment_revision": revision, "captured_at": captured_at,
            "counts": {"nodes": len(graph["nodes"]), "edges": len(graph["edges"])} if graph else None, **extra}


def _unavailable(sc_id, run_id, stage, reason) -> dict:
    return {**_graph_payload(sc_id, run_id, stage, None, None), "reason": reason}


def graph(rt: Runtime, scenario_id: str, stage: str = "baseline", strategy_id: str | None = None,
          simulation_id: str | None = None, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    if stage not in STAGES:
        raise bad_request("invalid_stage", f"stage must be one of {', '.join(STAGES)}")
    with session_scope() as db:
        row = _run_row(db, scenario_id, run_id) if run_id else _run_row(db, scenario_id)
        rid = row.run_id if row else None
        if stage == "baseline":
            snap = _latest_snapshot(db, rid, "baseline") if row else None
            if snap:
                return _graph_payload(scenario_id, rid, stage, json.loads(snap.graph_json), snap.environment_revision,
                                      inc._iso(snap.created_at))
            env = baseline_environment(rt)
            return _graph_payload(scenario_id, None, stage, to_cytoscape(build_graph(env)), environment_revision(env),
                                  derived=True, note="Approved baseline derived from the current configuration.")
        if stage == "attack":
            snap = _latest_snapshot(db, rid, "attack") if row else None
            if snap:
                return _graph_payload(scenario_id, rid, stage, json.loads(snap.graph_json), snap.environment_revision,
                                      inc._iso(snap.created_at))
            if row is not None:
                return _unavailable(scenario_id, rid, stage, "no attack evidence attributed to this run yet")
            env = baseline_environment(rt)
            ops = [ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]]
            g, result = _attack_graph(apply_ops(env, ops), _ctx_for(sc, None))
            return _graph_payload(scenario_id, None, stage, g, None, preview=True,
                                  note="PREVIEW: predicted attack surface if this scenario were run (not executed).",
                                  reachable_critical=result["reachable_critical"])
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
            before = _latest_snapshot(db, rid, "simulation_source")
            before_graph = json.loads(before.graph_json) if before else None
            diff = graph_diff(before_graph, chosen["predicted_graph"])
            return _graph_payload(scenario_id, rid, stage, chosen["predicted_graph"], chosen.get("after_revision"),
                                  simulation_id=row.simulation_id, strategy_id=chosen["strategy_id"], diff=diff,
                                  overlay=diff_overlay(before_graph, chosen["predicted_graph"], diff))
        snap = _latest_snapshot(db, rid, stage)
        if snap is None:
            reasons = {"actual": "not verified yet - the Actual graph is captured after remediation verification",
                       "rolled_back": "no rollback has been performed", "reset": "run has not been reset"}
            return _unavailable(scenario_id, rid, stage, reasons[stage])
        g = json.loads(snap.graph_json)
        ref = _latest_snapshot(db, rid, "attack")
        diff = graph_diff(json.loads(ref.graph_json), g) if ref else None
        return _graph_payload(scenario_id, rid, stage, g, snap.environment_revision, inc._iso(snap.created_at), diff=diff,
                              overlay=diff_overlay(json.loads(ref.graph_json), g, diff) if ref else None,
                              **json.loads(snap.details_json or "{}"))


# ------------------------------------------------------------------------------------------------- lifecycle: preview / run
def preview(rt: Runtime, scenario_id: str) -> dict:
    from .lab_reset import reset_ops

    out = scenario_service.preview(rt, scenario_id)
    env = rt.environment()
    restore = reset_ops(env, rt.lab, True)
    with session_scope() as db:
        other = _active_row(db)
    out["baseline_restoration"] = [describe_op(o, env) for o in restore]
    out["active_run"] = run_dict(other) if other else None
    out["isolation"] = ((f"Active run {other.run_id} ({other.scenario_id}) will be archived; " if other else "")
                        + "the lab is restored to the verified baseline before this run."
                        if rt.settings.is_fixture else
                        "AWS mode: the lab must already be at the verified baseline (use Reset first) before a new run.")
    return out


def _restore_baseline_fixture(rt: Runtime) -> list[dict]:
    from .lab_reset import reset_ops

    env = rt.environment(fresh=True)
    ops = reset_ops(env, rt.lab, True)
    if not ops:
        return []
    try:
        validate_ops(ops, env, rt.lab, "reset", (rt.settings.tag_key, rt.settings.tag_value))
    except SafetyError as exc:
        raise ServiceError(403, "safety_rejected", str(exc)) from exc
    results = rt.adapter.apply_changes(ops)
    with session_scope() as db:
        inc.record_operation(db, "reset", "lab", {"results": results, "match": inc.ops_match_entries(ops),
                                                  "window_start": (utcnow() - timedelta(minutes=1)).isoformat(),
                                                  "window_end": (utcnow() + timedelta(minutes=1)).isoformat(),
                                                  "boundary": {"id": f"reset-{uuid.uuid4().hex[:8]}", "at": utcnow().isoformat()},
                                                  "automatic": "baseline restoration before scenario run"})
    return results


def run(rt: Runtime, scenario_id: str, req: ScenarioRunRequest) -> dict:
    from .lab_reset import reset_ops

    sc = _scenario(rt, scenario_id)
    if not rt.settings.is_fixture and not (req.operation_token and req.approved_by and req.acknowledge):
        raise bad_request("approval_required", "AWS mode requires a previewed operation token, approved_by and acknowledge")
    with rt.lock:
        restored = []
        with session_scope() as db:
            prev = _active_row(db)
            prev_id = prev.run_id if prev else None
        if rt.settings.is_fixture:
            restored = _restore_baseline_fixture(rt)
        env = rt.environment(fresh=True)
        remaining = reset_ops(env, rt.lab, True)
        if remaining:
            raise conflict("baseline_required", "the lab is not at the verified baseline; reset the lab before running a scenario",
                           {"differences": [describe_op(o, env) for o in remaining]})
        with session_scope() as db:
            if prev_id:
                archive(rt, db, db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == prev_id)).one(),
                        reason=f"superseded by a new run of {scenario_id}", env=env)
        run_id = uuid.uuid4().hex[:10]
        baseline_rev = environment_revision(env)
        with session_scope() as db:
            row = ScenarioRunRow(run_id=run_id, scenario_id=scenario_id, status="SETTING_UP", active=True, archived=False,
                                 mode=rt.settings.mode, baseline_revision=baseline_rev,
                                 details_json=json.dumps({"stage_times": {"SETTING_UP": utcnow().isoformat()},
                                                          "baseline_restored": restored, "previous_run": prev_id}))
            db.add(row)
            db.flush()
            _snapshot(db, row, "baseline", to_cytoscape(build_graph(env)), baseline_rev, verified=True)
        try:
            result = scenario_service.run(rt, scenario_id, req, run_id=run_id)
        except Exception:
            with session_scope() as db:
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).one()
                row.active, row.archived = False, True
                _move(row, "FAILED")
            raise
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).one()
            status = result.get("status")
            if status in ("DRY_RUN", "SETUP_FAILED"):
                _move(row, "FAILED")
                row.active, row.archived = False, True  # nothing (dry run) or not everything (setup failure) was applied
            else:
                attribute(db, row)
                if row.status == "SETTING_UP":
                    _move(row, "WAITING_FOR_EVIDENCE")
                if row.status == "DETECTED":
                    _capture_attack(rt, db, row, sc)
            out_run = run_dict(row)
        return {**result, "run_id": run_id, "run": out_run, "baseline_restoration": restored}


# ------------------------------------------------------------------------------------------------- analyze / simulate
def _need_incident(row: ScenarioRunRow) -> int:
    if row.incident_id is None:
        raise conflict("no_evidence", "no detection is attributed to this run yet (WAITING_FOR_EVIDENCE)")
    return row.incident_id


def analyze(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    with rt.lock:
        with session_scope() as db:
            row = _require_active(db, scenario_id, run_id)
            if row.status == "WAITING_FOR_EVIDENCE":
                attribute(db, row)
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
    diff = graph_diff(before_graph, predicted) if predicted else None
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
    with rt.lock:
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
            analysis = json.loads(db.get(IncidentRow, iid).analysis_json)
            _snapshot(db, row, "simulation_source", analysis["attack_graph"], out["environment_revision"],
                      simulation_id=row.simulation_id, evaluation_timestamp=out.get("evaluation_timestamp"))
            _snapshot(db, row, "attack", analysis["attack_graph"], out["environment_revision"])
            _move(row, "SIMULATED")
    return strategies(rt, scenario_id)


def strategies(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    _scenario(rt, scenario_id)
    with session_scope() as db:
        row = _run_row(db, scenario_id, run_id) if run_id else _run_row(db, scenario_id)
        if row is None or not row.simulation_id:
            raise not_found(f"simulation for scenario {scenario_id}")
        incident = db.get(IncidentRow, row.incident_id)
        sim = json.loads(incident.analysis_json)["simulation"]
        src = _latest_snapshot(db, row.run_id, "simulation_source")
        before_graph = json.loads(src.graph_json) if src else None
        results = [_strategy_result(r, before_graph, sim.get("services_before")) for r in _strategy_rows(db, row)]
        return {"scenario_id": scenario_id, "run_id": row.run_id, "simulation_id": row.simulation_id,
                "environment_revision": sim["environment_revision"], "evaluation_timestamp": sim.get("evaluation_timestamp"),
                "evidence_revision": evidence_revision(incident), "services_before": sim.get("services_before"),
                "before_graph": before_graph, "strategy_results": results, "recommendation": sim["recommendation"],
                "formula": {"R": "(A0 - A1) / A0", "D": "weighted disruption of legitimate services", "S": "0.7(1 - R) + 0.3D"},
                "stale": rt.revision(fresh=False) != sim["environment_revision"]}


# ------------------------------------------------------------------------------------------------- approve / remediate
def approve(rt: Runtime, scenario_id: str, body: dict) -> dict:
    for f in ("run_id", "simulation_id", "strategy_id"):
        if not body.get(f):
            raise bad_request("binding_required", f"{f} is required to approve")
    with rt.lock:
        with session_scope() as db:
            row = _require_active(db, scenario_id, body["run_id"])
            if row.simulation_id != body["simulation_id"]:
                raise conflict("stale_simulation", "simulation_id is not the current simulation of this run; re-load strategies",
                               {"current_simulation_id": row.simulation_id})
            if body["strategy_id"] in SIMULATION_ONLY:
                raise conflict("not_executable", "the stop-application-clients baseline is simulation-only and cannot be approved")
            if "APPROVED" not in TRANSITIONS.get(row.status, set()):
                raise conflict("invalid_transition", f"cannot approve in status {row.status}")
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
                       "evidence_revision": evidence_revision(db.get(IncidentRow, iid)),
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
    with rt.lock:
        with session_scope() as db:
            row = _require_active(db, scenario_id, binding.get("run_id"))
            if row.archived or not row.active:
                raise conflict("run_archived", "the run is archived; execution is blocked")
            approval = _details(row).get("approval")
            if not approval or not approval.get("valid") or approval["action_id"] != body["action_id"]:
                raise conflict("approval_invalid", "no valid approval for this action in the active run; approve again")
            mismatched = [f for f in BINDING_FIELDS if binding.get(f) != approval.get(f)]
            if mismatched:
                raise conflict("binding_mismatch", f"approval binding differs in {', '.join(mismatched)}", {"fields": mismatched})
            if approval["strategy_id"] in SIMULATION_ONLY:
                raise conflict("not_executable", "simulation-only strategy cannot be executed")
            incident = db.get(IncidentRow, row.incident_id)
            if evidence_revision(incident) != approval["evidence_revision"]:
                _invalidate_approval(db, row, "new evidence arrived since approval")
                raise conflict("stale_evidence", "evidence changed since approval; re-analyze, re-simulate and re-approve")
            if as_utc(inc.parse_time(approval["expiry"])) < utcnow():
                raise ServiceError(403, "approval_expired", "approval has expired; re-approve")
            _move(row, "REMEDIATING")
            iid, rid = row.incident_id, row.run_id
        try:
            result = inc.remediate(rt, iid, RemediateRequest(action_id=body["action_id"], approval_token=body["approval_token"]))
        except ServiceError:
            with session_scope() as db:
                row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
                _invalidate_approval(db, row, "execution aborted")
                _move(row, "SIMULATED")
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
                _move(row, "FAILED")
        return {**result, "run_status": run_status(rid)}


def run_status(run_id: str) -> str | None:
    with session_scope() as db:
        row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
        return row.status if row else None


# ------------------------------------------------------------------------------------------------- verify / rollback
def verify(rt: Runtime, scenario_id: str, run_id: str | None = None) -> dict:
    sc = _scenario(rt, scenario_id)
    with rt.lock:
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
            g, _ = _attack_graph(env, _ctx_for(sc, db.get(IncidentRow, iid)))
            _snapshot(db, row, "actual", g, environment_revision(env), verification_id=out["id"],
                      security_status=sec, availability_status=out["availability_status"])
            out["run_status"] = row.status
        return out


def rollback(rt: Runtime, scenario_id: str, body: dict, preview_only: bool) -> dict:
    sc = _scenario(rt, scenario_id)
    with rt.lock:
        with session_scope() as db:
            row = _require_active(db, scenario_id, body.get("run_id"))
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
        out = inc.rollback(rt, iid, req)
        if preview_only or out.get("status") != "SUCCEEDED":
            return {**out, "scenario_id": scenario_id, "run_id": rid}
        with session_scope() as db:
            row = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == rid)).one()
            _invalidate_approval(db, row, "rolled back")
            row.simulation_id = None  # the simulation no longer describes the current configuration
            d = _details(row)
            d["rollback"] = {"at": utcnow().isoformat(), "operations": out["operations"], "warnings": out["warnings"]}
            _set_details(row, d)
            _move(row, "ROLLED_BACK")
            env = rt.environment()
            g, _ = _attack_graph(env, _ctx_for(sc, db.get(IncidentRow, iid)))
            _snapshot(db, row, "rolled_back", g, environment_revision(env))
            out["run_status"] = row.status
        return {**out, "scenario_id": scenario_id, "run_id": rid}


def on_reset(rt: Runtime, env_after, baseline_verified: bool) -> dict | None:
    """Called by lab_reset after a verified (non-dry-run) reset: archive the active run."""
    if not baseline_verified:
        return None
    with session_scope() as db:
        row = _active_row(db)
        if row is None:
            return None
        archive(rt, db, row, reason="lab reset", env=env_after)
        d = _details(row)
        return {"archived_run": row.run_id, "scenario_id": row.scenario_id,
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
                               "report_type": "SIMULATED (fixture mode)" if row.mode == "fixture" else "LIVE AWS",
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
        if run_id:
            row = _run_row(db, scenario_id, run_id)
        else:
            row = _run_row(db, scenario_id) or db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.scenario_id == scenario_id)
                                                          .order_by(ScenarioRunRow.id.desc())).first()
        if row is None:
            raise not_found(f"no run of scenario {scenario_id}")
        frozen = _details(row).get("frozen_report")
        if row.archived and frozen:
            return {**frozen, "immutable": True}
        return {**build_report(rt, db, row), "immutable": False}


def render_report_html(rep: dict) -> str:
    from html import escape

    parts = [f"<html><head><meta charset='utf-8'><title>AegisTwin report {escape(rep['run_id'])}</title>"
             "<style>body{font-family:system-ui;max-width:960px;margin:2rem auto;color:#111}pre{background:#f4f4f5;padding:8px;"
             "white-space:pre-wrap;font-size:12px}h2{border-bottom:1px solid #ddd}</style></head><body>",
             f"<h1>{escape(rep['report_type'])} REPORT - {escape(rep['scenario_id'])}</h1>",
             f"<p>Run {escape(rep['run_id'])} &middot; generated {escape(rep['generated_at'])} &middot; "
             f"{'final (immutable)' if rep.get('final') else 'live (run still active)'} &middot; digest {escape(rep['content_digest'])}</p>"]
    for i, key in enumerate(rep["section_order"], 1):
        parts.append(f"<h2>{i}. {escape(key.replace('_', ' ').title())}</h2><pre>"
                     f"{escape(json.dumps(rep['sections'].get(key), indent=2, default=str))}</pre>")
    parts.append("</body></html>")
    return "".join(parts)
