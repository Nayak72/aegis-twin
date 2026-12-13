"""Application operator session & laboratory context endpoints."""
from __future__ import annotations

from fastapi import APIRouter, Query, Request, Response

from ..schemas import BaselineReverifyRequest, OperatorLoginRequest
from ..services import auth_service, lab_controller
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api", tags=["auth", "lab"])


@router.get("/auth/session")
def auth_session(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    rt = get_runtime()
    return auth_service.session_status(request, rt.settings)


@router.post("/auth/login")
def auth_login(req: OperatorLoginRequest, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    rt = get_runtime()
    return auth_service.login_operator(
        request,
        response,
        rt.settings,
        operator_name=req.operator_name,
        secret=req.secret,
    )


@router.post("/auth/logout")
def auth_logout(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    rt = get_runtime()
    return auth_service.logout_operator(request, response, rt.settings)


@router.get("/lab/context")
def lab_context(request: Request, response: Response, viewed_run_id: str | None = Query(None)):
    response.headers["Cache-Control"] = "no-store"
    rt = get_runtime()
    return lab_controller.get_context(rt, request=request, viewed_run_id=viewed_run_id)


@router.post("/lab/baseline/reverify")
def baseline_reverify(request: Request, req: BaselineReverifyRequest | None = None):
    rt = get_runtime()
    op = auth_service.require_operator_session(request, rt.settings)
    body = req or BaselineReverifyRequest()
    return lab_controller.reverify_baseline(rt, op, reason=body.reason)
