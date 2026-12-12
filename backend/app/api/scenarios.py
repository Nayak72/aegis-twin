"""Scenario-centric API: the four canonical scenario workspaces are the only user-facing workflow."""
from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse

from ..schemas import (EvidenceObservationRequest, ScenarioApproveRequest, ScenarioRemediateRequest, ScenarioRollbackRequest, ScenarioRunRequest,
                       ScenarioRunScope, ScenarioWorkflowRequest)
from ..services import scenario_workspace as ws
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])


@router.get("/workflows/latest")
def latest_workflow(mode: str | None = Query(None, pattern="^(fixture|aws_rehearsal)$"), scenario_id: str | None = None):
    from ..services import scenario_executor
    return {"workflow": scenario_executor.latest(mode, scenario_id)}


@router.get("/workflows/{workflow_id}")
def workflow(workflow_id: str):
    from ..services import scenario_executor
    return scenario_executor.get(workflow_id)


@router.get("/evidence-observations/{observation_id}")
def evidence_observation(observation_id: str):
    from ..services import live_evidence_observation
    return live_evidence_observation.get(observation_id)


@router.get("/rehearsals/{rehearsal_id}")
def rehearsal(rehearsal_id: str, format: str = Query("json", pattern="^(json|html)$")):
    from ..services import rehearsal_service
    result = rehearsal_service.get(rehearsal_id)
    if format == "html":
        return HTMLResponse(rehearsal_service.render_html(result), headers={
            "Content-Disposition": f'attachment; filename="aegistwin-rehearsal-{result["rehearsal_id"]}.html"'})
    return result


@router.post("/{scenario_id}/rehearsal")
def run_rehearsal(scenario_id: str, req: ScenarioWorkflowRequest):
    from ..services import rehearsal_service
    return rehearsal_service.execute(get_runtime(), scenario_id, req.idempotency_key)


@router.post("/{scenario_id}/rehearsal-async", status_code=202)
def start_rehearsal(scenario_id: str, req: ScenarioWorkflowRequest):
    from ..services import rehearsal_workflow
    return rehearsal_workflow.start(get_runtime(), scenario_id, req.idempotency_key)


@router.get("/{scenario_id}/rehearsals")
def rehearsal_history(scenario_id: str):
    from ..services import rehearsal_service
    return rehearsal_service.history(scenario_id)


@router.post("/{scenario_id}/execute")
def execute(scenario_id: str, req: ScenarioWorkflowRequest):
    from ..services import scenario_executor
    return scenario_executor.execute(get_runtime(), scenario_id, req.idempotency_key)


@router.post("/{scenario_id}/execute-async", status_code=202)
def execute_async(scenario_id: str, req: ScenarioWorkflowRequest):
    from ..services import scenario_executor
    return scenario_executor.start(get_runtime(), scenario_id, req.idempotency_key)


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


@router.get("/{scenario_id}/live-evidence-readiness")
def live_evidence_readiness(scenario_id: str, run_id: str = Query(..., min_length=1)):
    from ..services import live_evidence_gate
    ws._scenario(get_runtime(), scenario_id)
    return {"scenario_id": scenario_id, "run_id": run_id, **live_evidence_gate.readiness(scenario_id, run_id)}


@router.post("/{scenario_id}/evidence-observations", status_code=202)
def start_evidence_observation(scenario_id: str, req: EvidenceObservationRequest):
    from ..services import live_evidence_observation
    return live_evidence_observation.start(get_runtime(), scenario_id, req.run_id, req.idempotency_key)


@router.get("/{scenario_id}/evidence-observations/latest")
def latest_evidence_observation(scenario_id: str, run_id: str = Query(..., min_length=1)):
    from ..services import live_evidence_observation
    ws._scenario(get_runtime(), scenario_id)
    return {"observation": live_evidence_observation.latest(scenario_id, run_id)}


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


@router.post("/{scenario_id}/live-scope-preview")
def live_scope_preview(scenario_id: str):
    from ..services import live_scope
    return live_scope.prepare(get_runtime(), scenario_id)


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
