from fastapi import APIRouter

from ..schemas import FeedbackRequest
from ..services import incident_service as inc
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/incidents", tags=["monitoring"])


@router.get("")
def incidents(severity: str | None = None, status: str | None = None):
    return inc.list_incidents(severity, status)


@router.post("/reevaluate")
def reevaluate():
    """Re-apply the current detection rules to stored events (after rule refinement)."""
    return inc.reevaluate(get_runtime())


@router.get("/{incident_id}")
def incident(incident_id: int):
    return inc.get_incident(incident_id)


@router.post("/{incident_id}/feedback")
def feedback(incident_id: int, req: FeedbackRequest):
    """Analyst disposition (Feedback stage of the threat-intelligence lifecycle)."""
    return inc.record_feedback(incident_id, req)


@router.post("/{incident_id}/close")
def close(incident_id: int):
    from ..errors import conflict
    from ..services import scenario_workspace as ws

    rt = get_runtime()
    if ws.legacy_scope(rt, incident_id):
        raise conflict("use_scenario_workspace", "scenario-owned detections are closed by resetting or re-running the scenario")
    return inc.close(rt, incident_id)
