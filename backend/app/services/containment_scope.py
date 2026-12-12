"""Fail-closed checks for a future live containment authorization.

There is intentionally no authorization creator or execution endpoint here.
The binding must eventually come from a trusted, persisted user authorization;
accepting a binding supplied by a browser would defeat this check.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from datetime import datetime

from ..core import scoring
from ..core.changes import apply_ops, environment_revision
from ..core.dependencies import evaluate_services
from ..core.lab_model import as_utc, utcnow
from ..core.safety import SafetyError, validate_ops
from ..schemas import ChangeOp, Environment


@dataclass(frozen=True)
class ContainmentBinding:
    """Exact candidate and context, populated only from a trusted authorization record."""
    scenario_id: str
    run_id: str
    simulation_id: str
    strategy_id: str
    account: str
    region: str
    operator_arn: str
    environment_revision: str
    evidence_revision: str
    threat_context_revision: str
    operation_digest: str
    targets: frozenset[str]
    operation_types: frozenset[str]
    maximum_disruption: float
    expires_at: datetime


def operation_digest(ops: list[ChangeOp]) -> str:
    """Full digest over exact ordered payloads, including policy documents and key IDs."""
    payload = [op.model_dump(mode="json") for op in ops]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def assess(binding: ContainmentBinding, *, scenario_id: str, run_id: str, simulation_id: str,
           strategy: dict, recommendation: dict, operator_arn: str, evidence_revision: str,
           threat_context_revision: str, env: Environment, lab, tag: tuple[str, str], now: datetime | None = None) -> dict:
    """Check necessary constraints only; success is not authority to mutate AWS.

    Caller must additionally check live evidence, identity, authorization status,
    freshness, workflow ownership, exact operation token, and execution safety at
    the mutation boundary. Candidate and revisions must come from stored state.
    """
    def reject(reason):
        return {"within_scope": False, "reason": reason}

    if not isinstance(binding.expires_at, datetime) or as_utc(binding.expires_at) <= as_utc(now or utcnow()):
        return reject("authorization_expired")
    if (not binding.operator_arn or operator_arn != binding.operator_arn or env.account_id != binding.account
            or env.region != binding.region or lab.account_id != binding.account or lab.region != binding.region):
        return reject("operator_or_lab_changed")
    if (not all((binding.scenario_id, binding.run_id, binding.simulation_id, binding.strategy_id,
                 binding.environment_revision, binding.evidence_revision, binding.threat_context_revision))
            or (scenario_id, run_id, simulation_id) != (binding.scenario_id, binding.run_id, binding.simulation_id)
            or strategy.get("strategy_id") != binding.strategy_id):
        return reject("workflow_binding_changed")
    if (environment_revision(env) != binding.environment_revision or evidence_revision != binding.evidence_revision
            or threat_context_revision != binding.threat_context_revision):
        return reject("context_changed")
    if not env.discovery_complete or env.guardrail_visibility not in ("complete", "not_in_organization") or env.authorization_uncertainty():
        return reject("authorization_uncertain")
    if (recommendation.get("strategy_id") != binding.strategy_id or recommendation.get("kind") != "complete"
            or strategy.get("applicable") is not True or strategy.get("simulation_only") is not False
            or strategy.get("unsafe") is not False or strategy.get("unknown_outcome") is not False
            or strategy.get("complete_containment") is not True):
        return reject("strategy_not_eligible")
    try:
        raw_ops = strategy.get("ops")
        if not isinstance(raw_ops, list) or not raw_ops:
            return reject("operations_missing")
        ops = [ChangeOp.model_validate(op) for op in raw_ops]
        if (operation_digest(ops) != binding.operation_digest or any(op.target not in binding.targets
                or op.op not in binding.operation_types for op in ops)):
            return reject("operations_out_of_scope")
        validate_ops(ops, env, lab, "remediation", tag)
        services = evaluate_services(apply_ops(env, ops))
    except (ValueError, TypeError, SafetyError):
        return reject("operations_invalid")
    if (not services or any(service.get("status") not in ("PASS", "FAIL") for service in services)
            or any(not service.requirements or service.criticality <= 0 for service in env.services)):
        return reject("service_outcome_unknown")
    maximum = binding.maximum_disruption
    if (isinstance(maximum, bool) or not isinstance(maximum, (int, float)) or not math.isfinite(maximum)
            or not 0 <= maximum <= 1):
        return reject("disruption_limit_invalid")
    disruption = scoring.disruption(services)
    if disruption > maximum:
        return {"within_scope": False, "reason": "disruption_limit_exceeded", "modelled_disruption": disruption}
    return {"within_scope": True, "reason": "necessary_checks_passed", "modelled_disruption": disruption}
