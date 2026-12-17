from fastapi import APIRouter, Query

from ..core.attack_analysis import path_elements
from ..core.changes import environment_revision
from ..core.dependencies import evaluate_services
from ..core.simulator import analyze_environment
from ..core.twin import build_graph, to_cytoscape
from ..services import incident_service as inc
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api", tags=["system"])


@router.get("/health")
def health():
    return {"status": "ok"}


@router.get("/status")
def status():
    return get_runtime().status()


def _env_payload(env):
    from ..core.twin import external_exposure

    return {"environment": env.model_dump(mode="json"), "revision": environment_revision(env),
            "external_exposure": external_exposure(build_graph(env)),
            "services": evaluate_services(env),
            "summary": {"identities": len(env.identities), "resources": len(env.resources),
                        "critical_assets": [r.id for r in env.resources if r.critical],
                        "inactive_credentials": [i.id for i in env.identities if not i.credential_active]}}


@router.get("/monitoring/health")
def monitoring_health(detailed: bool = Query(False)):
    """Read-only check of the Firebase telemetry pipeline (cloud responses + local Document Service) in Live Firebase mode."""
    import inspect

    rt = get_runtime()
    fn = rt.adapter.monitoring_health
    params = inspect.signature(fn).parameters
    out = fn(detailed=detailed) if "detailed" in params else fn()
    if not rt.settings.is_fixture:
        from ..adapters.firebase_evidence import monitoring_health as firebase_monitoring_health
        collector = rt.log_poller
        health = firebase_monitoring_health(
            rt.settings,
            last_poll_at=collector.last_poll_at if collector is not None and collector._running else None,
            last_error=collector.last_error if collector is not None else "Telemetry collector is not running",
        )
        if isinstance(out, dict):
            out = {**out, **health}
    if detailed and isinstance(out, dict):
        out = dict(out)
        out["listener_runtime"] = {
            "event_poll_enabled": bool(rt.settings.event_poll_enabled),
            "telemetry_collector_active": rt.consumer is not None,
            **dict(rt.monitor),
        }
    return out


@router.post("/monitoring/guardrail-sweep")
def guardrail_sweep():
    """Cross-check modelled Firebase user permissions across Security Rules and local Document Service."""
    rt = get_runtime()
    out = inc.guardrail_sweep(rt, rt.environment(fresh=True))
    if any(r.get("allowed_by_org") is False or r.get("oracle_decision") == "DENY" for r in out.get("results", [])):
        rt.environment(fresh=True)
    return out


@router.post("/monitoring/drift-check")
def drift_check():
    """Compare the discovered configuration with the approved baseline and raise R03 evidence for any drift."""
    from ..services.drift import check_drift

    return check_drift(get_runtime())


@router.get("/environment")
def environment():
    return _env_payload(get_runtime().environment())


@router.post("/environment/refresh")
def refresh():
    return _env_payload(get_runtime().environment(fresh=True))


@router.get("/twin")
def twin(incident_id: int | None = Query(None), view: str = Query("current")):
    """view: current | attack (incident) | predicted (requires strategy_id via /strategies) | actual (latest verification)."""
    rt = get_runtime()
    if incident_id is None:
        env = rt.environment()
        return {"view": "normal", "graph": to_cytoscape(build_graph(env)), "revision": environment_revision(env)}
    incident = inc.get_incident(incident_id)
    analysis = incident["analysis"]
    if view == "actual":
        env = rt.environment(fresh=True)
        ctx = inc.incident_context(incident_id)
        result, g = analyze_environment(env, ctx)
        nodes, edges = path_elements(result)
        return {"view": "actual_current", "graph": to_cytoscape(g, nodes, edges, set(result["reachable_critical"]), {ctx.affected_identity}),
                "analysis": result}
    if "attack_graph" in analysis:
        return {"view": "attack_before", "graph": analysis["attack_graph"], "analysis": analysis.get("attack")}
    env = rt.environment()
    return {"view": "normal", "graph": to_cytoscape(build_graph(env)), "note": "incident not analyzed yet"}
