"""Persist a read-only evidence wait; this is not a live scenario workflow."""
from __future__ import annotations

import json
import threading
import uuid

from sqlalchemy import select

from ..core.lab_model import utcnow
from ..database import session_scope
from ..errors import conflict, not_found
from ..models import EvidenceObservationRow, ScenarioRunRow
from . import live_evidence_wait, scenario_workspace

def _view(row):
    return {"observation_id": row.id, "scenario_id": row.scenario_id, "run_id": row.run_id, "status": row.status,
            "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat(),
            **json.loads(row.details_json or "{}")}


def get(observation_id):
    with session_scope() as db:
        row = db.get(EvidenceObservationRow, observation_id)
        if row is None:
            raise not_found("evidence observation")
        return _view(row)


def latest(scenario_id, run_id):
    with session_scope() as db:
        row = db.scalars(select(EvidenceObservationRow).where(EvidenceObservationRow.scenario_id == scenario_id,
                                                              EvidenceObservationRow.run_id == run_id)
                         .order_by(EvidenceObservationRow.created_at.desc(), EvidenceObservationRow.id.desc())).first()
        return _view(row) if row else None


def _record(observation_id, *, status=None, **details):
    with session_scope() as db:
        row = db.get(EvidenceObservationRow, observation_id)
        if row is None or row.status != "RUNNING":
            return
        data = json.loads(row.details_json or "{}")
        data.update(details)
        row.details_json = json.dumps(data)
        if status:
            row.status = status
        row.updated_at = utcnow()


def _worker(scenario_id, run_id, observation_id, timeout_seconds, poll_seconds):
    try:
        result = live_evidence_wait.wait_for_evidence(
            scenario_id, run_id, timeout_seconds=timeout_seconds, poll_seconds=poll_seconds,
            on_progress=lambda progress: _record(observation_id, readiness=progress))
        _record(observation_id, status=result["status"], result=result)
    except Exception as exc:  # noqa: BLE001 - never leave a worker marked RUNNING
        _record(observation_id, status="FAILED", error=f"Evidence observer failed: {type(exc).__name__}")


def reconcile_interrupted():
    """Do not restart observations after the backend process stops."""
    with session_scope() as db:
        for row in db.scalars(select(EvidenceObservationRow).where(EvidenceObservationRow.status == "RUNNING")).all():
            data = json.loads(row.details_json or "{}")
            data["error"] = "Backend stopped during observation; start a new observation if needed."
            row.status, row.details_json, row.updated_at = "INTERRUPTED", json.dumps(data), utcnow()


def start(rt, scenario_id, run_id, key):
    if rt.settings.mode != "firebase" or rt.settings.dry_run:
        raise conflict("live_observation_mode_required", "Live evidence observation requires Live Firebase mode.")
    if rt.settings.live_evidence_timeout_seconds <= 0 or rt.settings.live_evidence_poll_seconds <= 0:
        raise conflict("invalid_evidence_wait_settings", "Evidence timeout and poll interval must be positive.")
    scenario_workspace._scenario(rt, scenario_id)
    with rt.exclusive("live_evidence_observation.start"):
        with session_scope() as db:
            prior = db.scalars(select(EvidenceObservationRow).where(EvidenceObservationRow.idempotency_key == key)).first()
            if prior:
                if prior.scenario_id != scenario_id or prior.run_id != run_id:
                    raise conflict("idempotency_conflict", "This key belongs to a different evidence observation.")
                return _view(prior)
            run = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
            if not run or run.scenario_id != scenario_id or run.mode != "firebase" or not run.active or run.archived:
                raise conflict("active_firebase_run_required", "Evidence observation requires the selected active Live Firebase run.")
            running = db.scalars(select(EvidenceObservationRow).where(EvidenceObservationRow.run_id == run_id,
                                                                       EvidenceObservationRow.status == "RUNNING")).first()
            if running:
                raise conflict("observation_in_progress", "Evidence observation is already running for this run.",
                               {"observation_id": running.id})
            row = EvidenceObservationRow(id=uuid.uuid4().hex, idempotency_key=key, scenario_id=scenario_id,
                                         run_id=run_id, status="RUNNING", details_json=json.dumps({
                                             "timeout_seconds": rt.settings.live_evidence_timeout_seconds,
                                             "poll_seconds": rt.settings.live_evidence_poll_seconds}))
            db.add(row)
            db.flush()
            result = _view(row)
        try:
            threading.Thread(target=_worker, args=(scenario_id, run_id, result["observation_id"],
                                                   rt.settings.live_evidence_timeout_seconds, rt.settings.live_evidence_poll_seconds),
                             name="aegistwin-evidence-observer", daemon=True).start()
        except Exception as exc:
            _record(result["observation_id"], status="FAILED", error=f"Evidence observer could not start: {type(exc).__name__}")
            return get(result["observation_id"])
        return result
