from fastapi import APIRouter

from ..services import incident_service as inc
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/incidents", tags=["analysis"])


@router.post("/{incident_id}/analyze")
def analyze(incident_id: int):
    return inc.analyze(get_runtime(), incident_id)


@router.post("/{incident_id}/simulate")
def simulate(incident_id: int):
    return inc.simulate(get_runtime(), incident_id)


@router.get("/{incident_id}/strategies")
def strategies(incident_id: int):
    return inc.get_strategies(incident_id)
