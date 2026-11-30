from fastapi import APIRouter

from ..schemas import ScenarioRunRequest
from ..services import scenario_service
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/scenarios", tags=["scenarios"])


@router.get("")
def scenarios():
    return scenario_service.list_scenarios(get_runtime())


@router.post("/{scenario_id}/preview")
def preview(scenario_id: str):
    return scenario_service.preview(get_runtime(), scenario_id)


@router.post("/{scenario_id}/run")
def run(scenario_id: str, req: ScenarioRunRequest | None = None):
    return scenario_service.run(get_runtime(), scenario_id, req or ScenarioRunRequest())
