"""Durable fixture workflow. AWS execution is blocked until a scoped live authorizer exists."""
from __future__ import annotations

import json
import threading
import uuid

from sqlalchemy import select

from ..core.lab_model import utcnow
from ..database import session_scope
from ..errors import conflict, not_found
from ..models import ScenarioWorkflowRow
from ..schemas import ScenarioRunRequest
from . import scenario_workspace as ws


def _view(row):
    return {"workflow_id": row.id, "scenario_id": row.scenario_id, "mode": row.mode, "status": row.status,
            "stage": row.stage, "run_id": row.run_id, "created_at": row.created_at.isoformat(),
            "updated_at": row.updated_at.isoformat(), **json.loads(row.details_json or "{}")}


def get(workflow_id):
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        if row is None:
            raise not_found("workflow")
        return _view(row)


def latest(mode=None, scenario_id=None):
    with session_scope() as db:
        query = select(ScenarioWorkflowRow)
        if mode:
            query = query.where(ScenarioWorkflowRow.mode == mode)
        if scenario_id:
            query = query.where(ScenarioWorkflowRow.scenario_id == scenario_id)
        row = db.scalars(query.order_by(ScenarioWorkflowRow.created_at.desc(), ScenarioWorkflowRow.id.desc()).limit(1)).first()
        return _view(row) if row else None


def _update(workflow_id, *, stage=None, status=None, run_id=None, **details):
    with session_scope() as db:
        row = db.get(ScenarioWorkflowRow, workflow_id)
        data = json.loads(row.details_json or "{}")
        if stage:
            row.stage = stage
            data.setdefault("stage_times", {})[stage] = utcnow().isoformat()
        if status:
            row.status = status
        if run_id:
            row.run_id = run_id
        data.update(details)
        row.details_json = json.dumps(data, default=str)
        row.updated_at = utcnow()


def reconcile_interrupted():
    """Never retry a workflow after an uncertain process interruption."""
    with session_scope() as db:
        rows = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.status == "RUNNING")).all()
        for row in rows:
            data = json.loads(row.details_json or "{}")
            data["error"] = "Backend stopped during this stage; inspect the run before any retry."
            row.status = "INTERRUPTED"
            row.updated_at = utcnow()
            row.details_json = json.dumps(data)


def _reserve(rt, scenario_id, idempotency_key):
    # Do not reuse this path for AWS: fixture authorization does not grant any real-world operation.
    if not rt.settings.is_fixture:
        raise conflict("workflow_mode_unsupported", "Full workflow execution is currently available only in fixture mode.")
    ws._scenario(rt, scenario_id)
    with session_scope() as db:
        existing = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.idempotency_key == idempotency_key)).first()
        if existing:
            if existing.scenario_id != scenario_id or existing.mode != "fixture":
                raise conflict("idempotency_conflict", "This idempotency key belongs to a different execution scope.")
            return _view(existing), False
        running = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.status == "RUNNING")).first()
        if running:
            raise conflict("workflow_in_progress", "Another workflow is already running.", {"workflow_id": running.id})
        workflow_id = uuid.uuid4().hex
        row = ScenarioWorkflowRow(id=workflow_id, idempotency_key=idempotency_key, scenario_id=scenario_id,
                                  mode="fixture", status="RUNNING", stage="preparing", details_json="{}")
        db.add(row)
        db.flush()
        return _view(row), True


def _perform(rt, scenario_id, workflow_id):
    try:
        with rt.workflow_ownership(workflow_id, adopt_reserved=True):
            _perform_stages(rt, scenario_id, workflow_id)
    except Exception as exc:  # noqa: BLE001 - the worker must not leave a RUNNING record after an exception
        rt.cancel_workflow_reservation(workflow_id)
        _update(workflow_id, status="FAILED", error=f"{type(exc).__name__}: {exc}"[:500])


def _perform_stages(rt, scenario_id, workflow_id):
    try:
        _update(workflow_id, stage="running_scenario")
        result = ws.run(rt, scenario_id, ScenarioRunRequest())
        run_id = result["run_id"]
        _update(workflow_id, stage="analyzing", run_id=run_id)
        ws.analyze(rt, scenario_id, run_id)
        _update(workflow_id, stage="simulating")
        simulation = ws.simulate(rt, scenario_id, run_id)
        strategy_id = simulation["recommendation"]["strategy_id"]
        strategy = next((s for s in simulation["strategy_results"] if s["strategy_id"] == strategy_id), None)
        if not strategy or not strategy["execution_eligibility"]["eligible"]:
            raise conflict("strategy_not_eligible", "The recommended strategy is not eligible for execution.")
        _update(workflow_id, stage="containing", simulation_id=simulation["simulation_id"], strategy_id=strategy_id)
        approval = ws.approve(rt, scenario_id, {"run_id": run_id, "simulation_id": simulation["simulation_id"],
                                               "strategy_id": strategy_id, "approved_by": "local-dashboard-run-action",
                                               "acknowledge": True})
        execution = ws.remediate(rt, scenario_id, {"action_id": approval["id"], "approval_token": approval["approval_token"],
                                                   "binding": approval["binding"]})
        if execution["status"] != "SUCCEEDED":
            raise conflict("containment_incomplete", f"Containment status: {execution['status']}")
        _update(workflow_id, stage="verifying")
        verification = ws.verify(rt, scenario_id, run_id)
        _update(workflow_id, stage="reporting", security_status=verification.get("security_status"),
                availability_status=verification.get("availability_status"))
        ws.report(rt, scenario_id, run_id)
        _update(workflow_id, stage="report_ready", status="COMPLETED")
    except Exception as exc:  # noqa: BLE001 - persist failures; never retry mutations automatically
        _update(workflow_id, status="FAILED", error=f"{type(exc).__name__}: {exc}"[:500])


def execute(rt, scenario_id, idempotency_key):
    with rt.exclusive("scenario_executor.execute"):
        result, created = _reserve(rt, scenario_id, idempotency_key)
        if created:
            with rt.workflow_ownership(result["workflow_id"]):
                _perform_stages(rt, scenario_id, result["workflow_id"])
                return get(result["workflow_id"])
        return result


def start(rt, scenario_id, idempotency_key):
    if not rt.settings.is_fixture:
        raise conflict("workflow_mode_unsupported", "Full workflow execution is currently available only in fixture mode.")
    with session_scope() as db:
        existing = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.idempotency_key == idempotency_key)).first()
        if existing:
            if existing.scenario_id != scenario_id or existing.mode != "fixture":
                raise conflict("idempotency_conflict", "This idempotency key belongs to a different execution scope.")
            return _view(existing)
        running = db.scalars(select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.status == "RUNNING")).first()
        if running:
            raise conflict("workflow_in_progress", "Another workflow is already running.", {"workflow_id": running.id})
    with rt.exclusive("scenario_executor.start"):
        result, created = _reserve(rt, scenario_id, idempotency_key)
        if created:
            try:
                rt.reserve_workflow(result["workflow_id"])
                threading.Thread(target=_perform, args=(rt, scenario_id, result["workflow_id"]),
                                 name="aegistwin-fixture-workflow", daemon=True).start()
            except Exception as exc:
                rt.cancel_workflow_reservation(result["workflow_id"])
                _update(result["workflow_id"], status="FAILED", error=f"Worker could not start: {exc}"[:500])
                return get(result["workflow_id"])
        return result
