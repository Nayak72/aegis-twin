from fastapi import APIRouter, Query

from ..core.lab_model import knowledge
from ..schemas import ReplayRequest
from ..services import incident_service as inc
from ..services import scenario_service
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api", tags=["monitoring"])


@router.get("/events")
def events(limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0), service: str | None = None,
           outcome: str | None = None, data_source: str | None = None):
    return inc.list_events(limit, offset, service, outcome, data_source)


@router.post("/events/replay")
def replay(req: ReplayRequest):
    """Replay a prerecorded, clearly labelled dataset (demo fallback when live delivery is delayed)."""
    return scenario_service.replay(get_runtime(), req.dataset)


@router.get("/threat-rules/suggestions")
def suggestions():
    return inc.rule_suggestions()


@router.get("/threat-rules")
def threat_rules():
    return {"rules": knowledge("threat_rules.json"), "expected_behavior": knowledge("expected_behavior.json"),
            "mitre": knowledge("mitre_mapping.json"), "iocs": knowledge("ioc.json")}
