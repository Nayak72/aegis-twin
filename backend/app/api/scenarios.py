"""Scenario-centric API: the four canonical scenario workspaces are the only user-facing workflow."""
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse

from ..schemas import (EvidenceObservationRequest, ScenarioApproveRequest, ScenarioRemediateRequest, ScenarioRollbackRequest, ScenarioRunRequest,
                       ScenarioRunScope, ScenarioWorkflowRequest, WorkflowAuthorizeRequest, WorkflowCancelRequest,
                       WorkflowPreviewRequest, WorkflowStartRequest)
from ..services import auth_service, report_service, scenario_workspace as ws
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])


def legacy_step_guard(request: Request, *, mutating: bool) -> None:
    """Manual step endpoints (/run, /analyze, /simulate, /approve, /remediate, /verify, incident-scoped actions).

    The user-facing path is the universal workflow (POST /workflow/start). These steps exist only behind the
    test/diagnostic switch AEGIS_LEGACY_INCIDENT_WORKFLOW (never set in .env): by default they refuse with
    409 use_universal_workflow. Even when enabled they cannot bypass LabController ownership (an active workflow,
    reset or rollback reservation, or a running mutation, refuses them) or operator authentication for mutations."""
    from ..database import session_scope
    from ..errors import conflict
    from ..models import LabMutationLockRow, LabWorkflowReservationRow

    rt = get_runtime()
    if not rt.settings.legacy_incident_workflow:
        raise conflict("use_universal_workflow",
                       "Manual step endpoints are retired; start the scenario with POST /api/scenarios/{id}/workflow/start "
                       "(the universal workflow runs every applicable stage).")
    if mutating:
        auth_service.require_operator_session(request, rt.settings)
    with session_scope() as db:
        res = db.get(LabWorkflowReservationRow, rt.settings.environment_id)
        mlock = db.get(LabMutationLockRow, rt.settings.environment_id)
        if res is not None:
            raise conflict("workflow_in_progress", f"Laboratory is reserved by {res.owner_kind} {res.owner_id}.",
                           {"owner_kind": res.owner_kind, "owner_id": res.owner_id,
                            "workflow_id": res.owner_id if res.owner_kind == "workflow" else None})
        if mlock is not None:
            raise conflict("mutation_in_progress", f"An external mutation ({mlock.operation}) is executing.")
workflows_router = APIRouter(prefix="/api/workflows", tags=["workflows"])


@workflows_router.get("")
def list_workflows(scenario_id: str | None = None, limit: int = Query(20, ge=1, le=100)):
    """Workflow-level execution summaries (newest first). A workflow is reportable by workflow_id even when it was
    blocked or failed before scenario activation created a run (run_id is then null)."""
    from sqlalchemy import select

    from ..database import session_scope
    from ..models import ScenarioWorkflowRow
    rt = get_runtime()
    with session_scope() as db:
        q = select(ScenarioWorkflowRow).where(ScenarioWorkflowRow.environment_id == rt.settings.environment_id)
        if scenario_id:
            q = q.where(ScenarioWorkflowRow.scenario_id == scenario_id)
        rows = db.scalars(q.order_by(ScenarioWorkflowRow.created_at.desc(), ScenarioWorkflowRow.id.desc()).limit(limit)).all()
        return [{k: r_[k] for k in ("workflow_id", "scenario_id", "run_id", "status", "stage", "outcome", "progress_pct",
                                    "security_status", "availability_status", "report_status", "report_revision_id",
                                    "error_code", "error_message", "created_at", "updated_at")}
                for r_ in (lab_controller_serialize(r) for r in rows)]


def lab_controller_serialize(row):
    from ..services import lab_controller
    return lab_controller.serialize_workflow(row)


@workflows_router.get("/latest")
def latest_workflow_v2(mode: str | None = Query(None, pattern="^(fixture|firebase)$"), scenario_id: str | None = None):
    from ..services import scenario_executor
    rt = get_runtime()
    return {"workflow": scenario_executor.latest(mode, scenario_id, environment_id=rt.settings.environment_id)}


@workflows_router.get("/{workflow_id}")
def get_workflow_v2(workflow_id: str):
    from ..services import scenario_executor
    return scenario_executor.get(workflow_id)


@workflows_router.post("/{workflow_id}/authorize")
def authorize_workflow_v2(workflow_id: str, req: WorkflowAuthorizeRequest, request: Request):
    from ..services import scenario_executor
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    return scenario_executor.authorize(
        rt, workflow_id,
        purpose=req.purpose, approved_by=req.approved_by, acknowledge=req.acknowledge,
        operator_ctx=op, simulation_id=req.simulation_id, strategy_id=req.strategy_id,
        max_disruption=req.max_disruption, allowed_targets=req.allowed_targets,
        allowed_operation_types=req.allowed_operation_types,
    )


@workflows_router.post("/{workflow_id}/cancel")
def cancel_workflow_v2(workflow_id: str, request: Request, req: WorkflowCancelRequest | None = None):
    from ..services import scenario_executor
    rt = get_runtime()
    auth_service.require_operator_session(request, rt.settings)
    return scenario_executor.cancel(rt, workflow_id, reason=(req or WorkflowCancelRequest()).reason)


@workflows_router.get("/{workflow_id}/report")
def get_workflow_report_v2(workflow_id: str, format: str = Query("json", pattern="^(json|html)$")):
    rt = get_runtime()
    rep, html_str = report_service.get_workflow_report(rt, workflow_id)
    if format == "html":
        return HTMLResponse(html_str, headers={
            "Content-Disposition": f'attachment; filename="aegistwin-{rep.get("scenario_id", "workflow")}-{workflow_id}.html"'
        })
    return rep


@workflows_router.post("/{workflow_id}/report/retry")
def retry_workflow_report_v2(workflow_id: str, request: Request):
    rt = get_runtime()
    auth_service.require_operator_session(request, rt.settings)
    return report_service.retry_workflow_report(rt, workflow_id)


@router.post("/{scenario_id}/workflow/preview")
def workflow_preview(scenario_id: str, request: Request, req: WorkflowPreviewRequest | None = None):
    from ..services import scenario_executor
    rt = get_runtime()
    op = auth_service.session_status(request, rt.settings)
    ctx = auth_service.OperatorContext(
        authenticated=bool(op.get("authenticated")) or rt.settings.is_fixture,
        operator_name=op.get("operator_name") or ("fixture-operator" if rt.settings.is_fixture else ""),
        auth_method=op.get("auth_method") or "unconfigured",
        session_id=op.get("session_id"),
        is_simulated=rt.settings.is_fixture,
    )
    return scenario_executor.preview(rt, scenario_id, operator_ctx=ctx, reenable_service_accounts=(req or WorkflowPreviewRequest()).reenable_service_accounts)


@router.post("/{scenario_id}/workflow/start", status_code=202)
def workflow_start(scenario_id: str, req: WorkflowStartRequest, request: Request):
    from ..services import scenario_executor
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    return scenario_executor.start(
        rt, scenario_id, req.idempotency_key,
        operator_ctx=op, preview_id=req.preview_id, approved_by=req.approved_by,
        acknowledge=req.acknowledge, scope_mode=req.scope_mode,
        allowed_targets=req.allowed_targets, allowed_operation_types=req.allowed_operation_types,
        max_disruption=req.max_disruption, reenable_service_accounts=req.reenable_service_accounts,
    )


@router.get("/workflows/latest")
def latest_workflow(mode: str | None = Query(None, pattern="^(fixture|firebase)$"), scenario_id: str | None = None):
    from ..services import scenario_executor
    rt = get_runtime()
    return {"workflow": scenario_executor.latest(mode, scenario_id, environment_id=rt.settings.environment_id)}


@router.get("/workflows/{workflow_id}")
def workflow(workflow_id: str):
    from ..services import scenario_executor
    return scenario_executor.get(workflow_id)


@router.get("/evidence-observations/{observation_id}")
def evidence_observation(observation_id: str):
    from ..services import live_evidence_observation
    return live_evidence_observation.get(observation_id)


def _rehearsal_gone():
    from ..errors import ServiceError
    raise ServiceError(410, "rehearsal_retired",
                       "Rehearsal mode was retired: exactly two modes exist (Fixture and Live Firebase) and both run the "
                       "universal workflow. Historical rehearsal rows remain in the database read-only.")


@router.get("/rehearsals/{rehearsal_id}")
def rehearsal(rehearsal_id: str):
    _rehearsal_gone()


@router.post("/{scenario_id}/rehearsal")
def run_rehearsal(scenario_id: str):
    _rehearsal_gone()


@router.post("/{scenario_id}/rehearsal-async")
def start_rehearsal(scenario_id: str):
    _rehearsal_gone()


@router.get("/{scenario_id}/rehearsals")
def rehearsal_history(scenario_id: str):
    _rehearsal_gone()


@router.post("/{scenario_id}/execute")
def execute(scenario_id: str, req: ScenarioWorkflowRequest, request: Request):
    from ..services import scenario_executor
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    if not rt.settings.is_fixture:
        from ..errors import conflict
        raise conflict("use_universal_workflow", "Live Firebase workflows run via POST /workflow/preview -> POST /workflow/start.")
    return scenario_executor.execute(rt, scenario_id, req.idempotency_key)


@router.post("/{scenario_id}/execute-async", status_code=202)
def execute_async(scenario_id: str, req: ScenarioWorkflowRequest, request: Request):
    from ..services import scenario_executor
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    return scenario_executor.start(rt, scenario_id, req.idempotency_key, operator_ctx=op)


@router.get("")
def scenarios():
    return ws.list_scenarios(get_runtime())


@router.get("/active")
def active():
    return {"active": ws.active(get_runtime())}


@router.get("/{scenario_id}/workspace")
def workspace(scenario_id: str, run_id: str | None = None):
    return ws.workspace(get_runtime(), scenario_id, run_id)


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
def report(scenario_id: str, run_id: str | None = None, workflow_id: str | None = None, format: str = Query("json", pattern="^(json|html)$")):
    rt = get_runtime()
    if workflow_id:
        rep, html_str = report_service.get_workflow_report(rt, workflow_id)
        if format == "html":
            return HTMLResponse(html_str, headers={
                "Content-Disposition": f'attachment; filename="aegistwin-{scenario_id}-{workflow_id}.html"'
            })
        return rep
    rep = ws.report(rt, scenario_id, run_id)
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
def run(scenario_id: str, request: Request, req: ScenarioRunRequest | None = None):
    legacy_step_guard(request, mutating=True)
    return ws.run(get_runtime(), scenario_id, req or ScenarioRunRequest())


@router.post("/{scenario_id}/analyze")
def analyze(scenario_id: str, request: Request, req: ScenarioRunScope | None = None):
    legacy_step_guard(request, mutating=False)
    return ws.analyze(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/simulate")
def simulate(scenario_id: str, request: Request, req: ScenarioRunScope | None = None):
    legacy_step_guard(request, mutating=False)
    return ws.simulate(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/approve")
def approve(scenario_id: str, req: ScenarioApproveRequest, request: Request):
    legacy_step_guard(request, mutating=True)
    return ws.approve(get_runtime(), scenario_id, req.model_dump())


@router.post("/{scenario_id}/remediate")
def remediate(scenario_id: str, req: ScenarioRemediateRequest, request: Request):
    legacy_step_guard(request, mutating=True)
    return ws.remediate(get_runtime(), scenario_id, req.model_dump())


@router.post("/{scenario_id}/verify")
def verify(scenario_id: str, request: Request, req: ScenarioRunScope | None = None):
    legacy_step_guard(request, mutating=False)
    return ws.verify(get_runtime(), scenario_id, (req or ScenarioRunScope()).run_id)


@router.post("/{scenario_id}/rollback/preview")
def rollback_preview(scenario_id: str, req: ScenarioRollbackRequest | None = None):
    return ws.rollback(get_runtime(), scenario_id, (req or ScenarioRollbackRequest()).model_dump(), preview_only=True)


@router.post("/{scenario_id}/rollback")
def rollback(scenario_id: str, req: ScenarioRollbackRequest, request: Request):
    # Rollback is a real recovery action (not a manual workflow step): LabController ownership + operator auth.
    auth_service.require_operator_session(request, get_runtime().settings)
    return ws.rollback(get_runtime(), scenario_id, req.model_dump(), preview_only=False)
