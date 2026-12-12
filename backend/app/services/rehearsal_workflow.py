"""Background wrapper for the isolated, model-only AWS rehearsal."""
from __future__ import annotations

import threading
import uuid

from sqlalchemy import select

from ..core.scenario_registry import get_registry
from ..database import session_scope
from ..errors import conflict, not_found
from ..models import ScenarioWorkflowRow
from . import rehearsal_service, scenario_executor


def _worker(rt, scenario_id, key, workflow_id):
    try:
        scenario_executor._update(workflow_id, stage="discovering_and_simulating")
        result = rehearsal_service.execute(rt, scenario_id, key)
        scenario_executor._update(workflow_id, stage="report_ready", status="COMPLETED", rehearsal_id=result["rehearsal_id"])
    except Exception as exc:  # noqa: BLE001 - a failed rehearsal is visible and is never retried automatically
        scenario_executor._update(workflow_id, status="FAILED", error=f"{type(exc).__name__}: {exc}"[:500])


def start(rt, scenario_id, key):
    if rt.settings.mode != "aws" or not rt.settings.dry_run:
        raise conflict("rehearsal_mode_required", "An AWS rehearsal requires AEGIS_MODE=aws and AEGIS_DRY_RUN=true.")
    if get_registry(rt.settings.fixture_dir).get(scenario_id) is None:
        raise not_found("scenario")
    with session_scope() as db:
        prior = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.idempotency_key == key)).first()
        if prior:
            if prior.scenario_id != scenario_id or prior.mode != "aws_rehearsal":
                raise conflict("idempotency_conflict", "This idempotency key belongs to a different execution scope.")
            return scenario_executor._view(prior)
        running = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.status == "RUNNING")).first()
        if running:
            raise conflict("workflow_in_progress", "Another workflow is already running.", {"workflow_id": running.id})
    with rt.exclusive("rehearsal_workflow.start"):
        with session_scope() as db:
            prior = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.idempotency_key == key)).first()
            if prior:
                if prior.scenario_id != scenario_id or prior.mode != "aws_rehearsal":
                    raise conflict("idempotency_conflict", "This idempotency key belongs to a different execution scope.")
                return scenario_executor._view(prior)
            running = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.status == "RUNNING")).first()
            if running:
                raise conflict("workflow_in_progress", "Another workflow is already running.", {"workflow_id": running.id})
            workflow_id = uuid.uuid4().hex
            row = ScenarioWorkflowRow(id=workflow_id, idempotency_key=key, scenario_id=scenario_id,
                                      mode="aws_rehearsal", status="RUNNING", stage="preparing", details_json="{}")
            db.add(row)
            db.flush()
            result = scenario_executor._view(row)
        try:
            threading.Thread(target=_worker, args=(rt, scenario_id, key, workflow_id),
                             name="aegistwin-rehearsal", daemon=True).start()
        except Exception as exc:
            scenario_executor._update(workflow_id, status="FAILED", error=f"Worker could not start: {exc}"[:500])
            return scenario_executor.get(workflow_id)
        return result
