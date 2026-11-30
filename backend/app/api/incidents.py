from fastapi import APIRouter

from ..services import incident_service as inc
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/incidents", tags=["monitoring"])


@router.get("")
def incidents(severity: str | None = None, status: str | None = None):
    return inc.list_incidents(severity, status)


@router.get("/{incident_id}")
def incident(incident_id: int):
    return inc.get_incident(incident_id)


@router.post("/{incident_id}/close")
def close(incident_id: int):
    return inc.close(get_runtime(), incident_id)
