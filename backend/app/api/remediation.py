"""Deprecated incident-scoped remediation routes (delegated to the scenario workspace for scenario-owned incidents) and
the lab reset routes."""
from fastapi import APIRouter, Request

from ..schemas import ApproveRequest, RemediateRequest, ResetPreviewRequest, ResetRequest, RollbackRequest, VerifyRequest
from ..services import auth_service, incident_service as inc
from ..services import lab_reset
from ..services import scenario_workspace as ws
from ..services.runtime import get_runtime
from .scenarios import legacy_step_guard

router = APIRouter(prefix="/api", tags=["remediation"])


@router.post("/incidents/{incident_id}/approve")
def approve(incident_id: int, req: ApproveRequest, request: Request):
    rt = get_runtime()
    legacy_step_guard(request, mutating=True)
    scope = ws.legacy_scope(rt, incident_id)
    if not scope:
        return inc.approve(rt, incident_id, req)
    sid, rid = scope
    return ws.approve(rt, sid, {"run_id": rid, "simulation_id": ws.current_simulation_id(sid, rid), "strategy_id": req.strategy_id,
                                "approved_by": req.approved_by, "acknowledge": req.acknowledge})


@router.post("/incidents/{incident_id}/remediate")
def remediate(incident_id: int, req: RemediateRequest, request: Request):
    rt = get_runtime()
    legacy_step_guard(request, mutating=True)
    scope = ws.legacy_scope(rt, incident_id)
    if not scope:
        return inc.remediate(rt, incident_id, req)
    sid, rid = scope  # legacy clients do not send the binding: the stored one is used, every other check still applies
    return ws.remediate(rt, sid, {"action_id": req.action_id, "approval_token": req.approval_token, "binding": ws.current_binding(sid, rid)})


@router.post("/incidents/{incident_id}/verify")
def verify(incident_id: int, request: Request, req: VerifyRequest | None = None):
    rt = get_runtime()
    legacy_step_guard(request, mutating=False)
    scope = ws.legacy_scope(rt, incident_id)
    return ws.verify(rt, *scope) if scope else inc.verify(rt, incident_id, req or VerifyRequest())


@router.post("/incidents/{incident_id}/rollback")
def rollback(incident_id: int, req: RollbackRequest, request: Request):
    rt = get_runtime()
    preview_only = req.preview_only or not req.operation_token
    if not preview_only:
        auth_service.require_operator_session(request, rt.settings)
    scope = ws.legacy_scope(rt, incident_id)
    if not scope:
        return inc.rollback(rt, incident_id, req)
    sid, rid = scope
    return ws.rollback(rt, sid, {"run_id": rid, "operation_token": req.operation_token, "approved_by": req.approved_by,
                                 "acknowledge": req.acknowledge}, preview_only=preview_only)


@router.post("/lab/reset/preview")
def reset_preview(req: ResetPreviewRequest | None = None):
    return lab_reset.preview(get_runtime(), (req or ResetPreviewRequest()).reenable_service_accounts)


@router.post("/lab/reset")
def reset(req: ResetRequest, request: Request):
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    return lab_reset.execute(rt, req, operator_ctx=op)


@router.get("/lab/reset/{reset_id}")
def reset_status(reset_id: str):
    return lab_reset.get_reset(get_runtime(), reset_id)
