from fastapi import APIRouter

from ..schemas import ApproveRequest, RemediateRequest, ResetPreviewRequest, ResetRequest, RollbackRequest, VerifyRequest
from ..services import incident_service as inc
from ..services import lab_reset
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api", tags=["remediation"])


@router.post("/incidents/{incident_id}/approve")
def approve(incident_id: int, req: ApproveRequest):
    return inc.approve(get_runtime(), incident_id, req)


@router.post("/incidents/{incident_id}/remediate")
def remediate(incident_id: int, req: RemediateRequest):
    return inc.remediate(get_runtime(), incident_id, req)


@router.post("/incidents/{incident_id}/verify")
def verify(incident_id: int, req: VerifyRequest | None = None):
    return inc.verify(get_runtime(), incident_id, req or VerifyRequest())


@router.post("/incidents/{incident_id}/rollback")
def rollback(incident_id: int, req: RollbackRequest):
    return inc.rollback(get_runtime(), incident_id, req)


@router.post("/lab/reset/preview")
def reset_preview(req: ResetPreviewRequest | None = None):
    return lab_reset.preview(get_runtime(), (req or ResetPreviewRequest()).reactivate_keys)


@router.post("/lab/reset")
def reset(req: ResetRequest):
    return lab_reset.execute(get_runtime(), req)
