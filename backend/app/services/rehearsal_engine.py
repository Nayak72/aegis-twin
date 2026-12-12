"""Pure, model-only rehearsal computation over a private AWS discovery copy.

This module does not call AWS or write events, runs, or snapshots to the live database.
Its results are not live evidence or live verification.
"""
from __future__ import annotations

from types import SimpleNamespace

from ..adapters.rehearsal import RehearsalEnvironment
from ..core.attack_analysis import path_elements
from ..core.changes import describe_op, environment_revision
from ..core.dependencies import evaluate_services
from ..core.graph_diff import diff_overlay, graph_diff
from ..core.lab_model import utcnow
from ..core.safety import validate_ops
from ..core.scenario_registry import get_registry
from ..core.simulator import IncidentContext, analyze_environment, run_simulation
from ..core.threat_intelligence import DetectionContext, detect, normalize, sessions_from_incident
from ..core.twin import build_graph, to_cytoscape
from ..schemas import ChangeOp
from .lab_reset import restoration_plan, verify_reset
from .scenario_service import render_dataset


def _graph(env, ctx=None):
    if ctx is None:
        return to_cytoscape(build_graph(env))
    analysis, graph = analyze_environment(env, ctx)
    nodes, edges = path_elements(analysis)
    return to_cytoscape(graph, nodes, edges, set(analysis["reachable_critical"]), {ctx.affected_identity})


def _redact(value, key_ids):
    if isinstance(value, dict):
        return {k: _redact(v, key_ids) for k, v in value.items() if k not in {"access_key_id", "ops"}}
    if isinstance(value, list):
        return [_redact(v, key_ids) for v in value]
    if isinstance(value, str):
        for key_id in key_ids:
            value = value.replace(key_id, "[redacted]")
    return value


def evaluate(discovered, lab, fixture_dir, scenario_id, *, known_sessions, tag=("aegistwin", "lab"), rehearsal_id=None):
    """Return simulated evidence, graphs, strategies and model outcomes for the selected lab scenario."""
    scenario = get_registry(fixture_dir).get(scenario_id)
    if scenario is None:
        raise ValueError("unknown scenario")
    model = RehearsalEnvironment(discovered, account_id=lab.account_id, region=lab.region)
    key_ids = [key.access_key_id for identity in discovered.identities for key in identity.access_keys if key.access_key_id]
    source_snapshot = model.snapshot().model_dump(mode="json")
    restore, restoration_notes = restoration_plan(model.snapshot(), lab, True, sessions=known_sessions)
    validate_ops(restore, model.snapshot(), lab, "reset", tag)
    baseline = model.apply(restore)
    baseline_check = verify_reset(baseline, lab, True, known_sessions, actual=None, fixture=False)
    if not baseline_check["model_verified"]:
        raise ValueError("modelled baseline cannot be verified; rehearsal stopped")
    setup = [ChangeOp(**lab.render(op)) for op in scenario["setup_operations"]]
    validate_ops(setup, baseline, lab, "scenario", tag)
    configured = model.apply(setup)

    records, meta = render_dataset(SimpleNamespace(lab=lab), f"scenario_{scenario['number']}", run_id=rehearsal_id)
    received = utcnow()
    events = [normalize(record, lab, received, "rehearsal") for record in records]
    drafts, _ = detect(events, DetectionContext(lab))
    incident = next((d for d in drafts if d["scenario_id"] == scenario_id and
                     d["affected_identity"] == scenario["affected_identity"]), None)
    if incident is None:
        raise ValueError("rehearsal evidence did not produce the expected scenario detection")
    ctx = IncidentContext(0, incident["affected_identity"], sessions_from_incident(incident),
                          set(incident["observed_critical_access"]), received)
    simulation = run_simulation(configured, ctx, lab)
    configured_graph = _graph(configured, ctx)
    for strategy in simulation["strategies"]:
        predicted = strategy.get("predicted_graph")
        if predicted:
            diff = graph_diff(configured_graph, predicted, ops=strategy.get("ops"), evidence_quality="predicted",
                              guardrail_visibility=configured.guardrail_visibility,
                              authorization_uncertainty=configured.authorization_uncertainty())
            strategy["graph_diff"] = diff
            strategy["diff_overlay"] = diff_overlay(configured_graph, predicted, diff)
    chosen_id = simulation["recommendation"]["strategy_id"]
    chosen = next((s for s in simulation["strategies"] if s["strategy_id"] == chosen_id), None)
    if not chosen or not chosen["applicable"] or chosen.get("simulation_only") or chosen.get("unsafe"):
        raise ValueError("no eligible modelled containment strategy")
    containment = [ChangeOp(**op) for op in chosen["ops"]]
    validate_ops(containment, configured, lab, "remediation", tag)
    resulting = model.apply(containment)
    after, _ = analyze_environment(resulting, ctx)
    resulting_graph = _graph(resulting, ctx)
    resulting_diff = graph_diff(configured_graph, resulting_graph, ops=chosen["ops"], evidence_quality="simulated",
                                guardrail_visibility=resulting.guardrail_visibility,
                                authorization_uncertainty=resulting.authorization_uncertainty())
    services = evaluate_services(resulting)
    uncertainty = resulting.authorization_uncertainty()
    if resulting.guardrail_visibility in ("unavailable", "observed_only"):
        uncertainty = uncertainty or [f"Organizational guardrail visibility is {resulting.guardrail_visibility}."]
    # These are independently recomputed model facts, never AWS verification results.
    security = "FAIL" if after["reachable_critical"] else "UNKNOWN" if after["unknown_critical"] else "PASS"
    if uncertainty and security == "PASS":
        security = "UNKNOWN"
    output = {
        "scenario_id": scenario_id, "mode": "aws_rehearsal", "evidence_source": "rehearsal",
        "warning": "Simulated from a discovery copy; no AWS scenario activity, mutation or live verification occurred.",
        "source_revision": model.source_revision, "rehearsal_id": meta["run_id"],
        "source_snapshot": {"revision": model.source_revision, "environment": source_snapshot,
                            "note": "Read-only discovery snapshot; access-key identifiers are redacted."},
        "baseline": {"model_verified": baseline_check["model_verified"], "actual_verified": False,
                     "restoration": [describe_op(op, discovered) for op in restore], "notes": restoration_notes,
                     "graph": _graph(baseline)},
        "configured": {"revision": environment_revision(configured), "graph": configured_graph},
        "detection": {k: incident[k] for k in ("scenario_id", "classification", "severity", "rules", "timeline", "mitre")},
        "analysis": simulation["before"],
        "simulation": {"strategies": simulation["strategies"], "recommendation": simulation["recommendation"]},
        "containment": {"strategy_id": chosen_id, "status": "SIMULATED", "changes": chosen["planned_changes"]},
        "verification": {"method": "independent model recomputation", "security_status": security,
                         "critical_reachable": after["reachable_critical"], "unknown_critical": after["unknown_critical"],
                         "services": services, "actual_aws_verified": False,
                         "authorization_uncertainty": uncertainty},
        "resulting_graph": resulting_graph, "resulting_diff": resulting_diff,
        "resulting_overlay": diff_overlay(configured_graph, resulting_graph, resulting_diff),
    }
    return _redact(output, key_ids)
