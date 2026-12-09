"""Scenario-centric API: the four canonical scenario workspaces are the only user-facing workflow."""
from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse

from ..schemas import (ScenarioApproveRequest, ScenarioRemediateRequest, ScenarioRollbackRequest, ScenarioRunRequest,
                       ScenarioRunScope)
from ..services import scenario_workspace as ws
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])


@router.get("")
def scenarios():
    return ws.list_scenarios(get_runtime())


@router.get("/active")
def active():
    return {"active": ws.active(get_runtime())}


@router.get("/{scenario_id}/workspace")
def workspace(scenario_id: str):
    return ws.workspace(get_runtime(), scenario_id)


@router.get("/{scenario_id}/evidence")
def evidence(scenario_id: str, run_id: str | None = None):
    return ws.evidence(get_runtime(), scenario_id, run_id)


@router.get("/{scenario_id}/graph")
def graph(scenario_id: str, stage: str = Query("baseline"), strategy_id: str | None = None, simulation_id: str | None = None,
          run_id: str | None = None):
    return ws.graph(get_runtime(), scenario_id, stage, strategy_id or None, simulation_id or None, run_id or None)


@router.get("/{scenario_id}/strategies")
def strategies(scenario_id: str, run_id: str | None = None):
    return ws.strategies(get_runtime(), scenario_id, run_id)


@router.get("/{scenario_id}/report")
def report(scenario_id: str, run_id: str | None = None, format: str = Query("json", pattern="^(json|html)$")):
    rep = ws.report(get_runtime(), scenario_id, run_id)
    if format == "html":
        return HTMLResponse(ws.render_report_html(rep), headers={
            "Content-Disposition": f'attachment; filename="aegistwin-{scenario_id}-{rep["run_id"]}.html"'})
    return rep


@router.get("/{scenario_id}/history")
def history(scenario_id: str):
    return ws.history(get_runtime(), scenario_id)


@router.post("/{scenario_id}/preview")
def preview(scenario_id: str):
    return ws.preview(get_runtime(), scenario_id)


@router.post("/{scenario_id}/run")
def run(scenario_id: str, req: ScenarioRunRequest | None = None):
    return ws.run(get_runtime(), scenario_id, req or ScenarioRunRequest())


@router.post("/{scenario_id}/analyze")
def analyze(scenario_id: str, req: ScenarioRunScope | None = None):
    return ws.analyze(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/simulate")
def simulate(scenario_id: str, req: ScenarioRunScope | None = None):
    return ws.simulate(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/approve")
def approve(scenario_id: str, req: ScenarioApproveRequest):
    return ws.approve(get_runtime(), scenario_id, req.model_dump())


@router.post("/{scenario_id}/remediate")
def remediate(scenario_id: str, req: ScenarioRemediateRequest):
    return ws.remediate(get_runtime(), scenario_id, req.model_dump())


@router.post("/{scenario_id}/verify")
def verify(scenario_id: str, req: ScenarioRunScope | None = None):
    return ws.verify(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/rollback/preview")
def rollback_preview(scenario_id: str, req: ScenarioRollbackRequest | None = None):
    return ws.rollback(get_runtime(), scenario_id, (req or ScenarioRollbackRequest()).model_dump(), preview_only=True)


@router.post("/{scenario_id}/rollback")
def rollback(scenario_id: str, req: ScenarioRollbackRequest):
    return ws.rollback(get_runtime(), scenario_id, req.model_dump(), preview_only=False)
