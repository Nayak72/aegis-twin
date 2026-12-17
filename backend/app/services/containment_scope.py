"""Fail-closed checks for a future live GCP containment authorization."""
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
    """Exact candidate and context populated only from a trusted persisted authorization record."""

    scenario_id: str
    run_id: str
    simulation_id: str
    strategy_id: str
    project_id: str
    region: str
    cloud_principal: str
    environment_revision: str
    evidence_revision: str
    threat_context_revision: str
    operation_digest: str
    targets: frozenset[str]
    operation_types: frozenset[str]
    maximum_disruption: float
    expires_at: datetime


def operation_digest(ops: list[ChangeOp]) -> str:
    payload = [op.model_dump(mode="json") for op in ops]
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def assess(
    binding: ContainmentBinding,
    *,
    scenario_id: str,
    run_id: str,
    simulation_id: str,
    strategy: dict,
    recommendation: dict,
    cloud_principal: str,
    evidence_revision: str,
    threat_context_revision: str,
    env: Environment,
    lab,
    now: datetime | None = None,
) -> dict:
    """Check necessary containment binding constraints before mutation."""

    def reject(reason: str) -> dict:
        return {"within_scope": False, "reason": reason}

    if not isinstance(binding.expires_at, datetime) or as_utc(binding.expires_at) <= as_utc(now or utcnow()):
        return reject("authorization_expired")
    if (
        not binding.cloud_principal
        or cloud_principal != binding.cloud_principal
        or env.project_id != binding.project_id
        or env.region != binding.region
        or lab.project_id != binding.project_id
        or lab.region != binding.region
    ):
        return reject("operator_or_lab_changed")
    if (
        not all(
            (
                binding.scenario_id,
                binding.run_id,
                binding.simulation_id,
                binding.strategy_id,
                binding.environment_revision,
                binding.evidence_revision,
                binding.threat_context_revision,
            )
        )
        or (scenario_id, run_id, simulation_id) != (binding.scenario_id, binding.run_id, binding.simulation_id)
        or strategy.get("strategy_id") != binding.strategy_id
    ):
        return reject("workflow_binding_changed")
    if (
        environment_revision(env) != binding.environment_revision
        or evidence_revision != binding.evidence_revision
        or threat_context_revision != binding.threat_context_revision
    ):
        return reject("context_changed")
    if (
        not env.discovery_complete
        or env.guardrail_visibility not in ("complete", "standalone_no_org")
        or env.authorization_uncertainty()
    ):
        return reject("authorization_uncertain")
    if (
        recommendation.get("strategy_id") != binding.strategy_id
        or recommendation.get("kind") != "complete"
        or strategy.get("applicable") is not True
        or strategy.get("simulation_only") is not False
        or strategy.get("unsafe") is not False
        or strategy.get("unknown_outcome") is not False
        or strategy.get("complete_containment") is not True
    ):
        return reject("strategy_not_eligible")
    try:
        raw_ops = strategy.get("ops")
        if not isinstance(raw_ops, list) or not raw_ops:
            return reject("operations_missing")
        ops = [ChangeOp.model_validate(op) for op in raw_ops]
        if operation_digest(ops) != binding.operation_digest or any(
            op.target not in binding.targets or op.op not in binding.operation_types for op in ops
        ):
            return reject("operations_out_of_scope")
        validate_ops(ops, env, lab, "remediation")
        services = evaluate_services(apply_ops(env, ops))
    except (ValueError, TypeError, SafetyError):
        return reject("operations_invalid")
    if not services or any(service.get("status") not in ("PASS", "FAIL") for service in services) or any(
        not service.requirements or service.criticality <= 0 for service in env.services
    ):
        return reject("service_outcome_unknown")
    maximum = binding.maximum_disruption
    if isinstance(maximum, bool) or not isinstance(maximum, (int, float)) or not math.isfinite(maximum) or not 0 <= maximum <= 1:
        return reject("disruption_limit_invalid")
    disruption = scoring.disruption(services)
    if disruption > maximum:
        return reject("disruption_exceeds_limit")
    return {"within_scope": True, "reason": "within_approved_scope", "predicted_disruption": disruption}
