"""Deprecated incident-scoped analysis routes. Scenario-owned incidents are delegated to the scenario workspace (same
guards); scenario-less incidents are rejected unless the legacy diagnostic workflow is enabled."""
from fastapi import APIRouter

from ..services import incident_service as inc
from ..services import scenario_workspace as ws
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api/incidents", tags=["analysis (legacy)"])


@router.post("/{incident_id}/analyze")
def analyze(incident_id: int):
    rt = get_runtime()
    scope = ws.legacy_scope(rt, incident_id)
    return ws.analyze(rt, *scope) if scope else inc.analyze(rt, incident_id)


@router.post("/{incident_id}/simulate")
def simulate(incident_id: int):
    rt = get_runtime()
    scope = ws.legacy_scope(rt, incident_id)
    if scope:
        ws.simulate(rt, *scope)
        return inc.get_strategies(incident_id)
    return inc.simulate(rt, incident_id)


@router.get("/{incident_id}/strategies")
def strategies(incident_id: int):
    out = inc.get_strategies(incident_id)
    try:
        current = get_runtime().revision(fresh=get_runtime().settings.is_fixture)  # Live GCP: cached discovery, no extra calls
    except Exception:  # noqa: BLE001
        current = None
    out["current_revision"] = current
    out["stale"] = current is not None and current != out["environment_revision"]
    return out
