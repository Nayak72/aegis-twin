"""Pure GCP scope checks: no cloud mutation."""
from dataclasses import replace
from datetime import timedelta

import pytest

from app.core.changes import environment_revision
from app.core.lab_model import utcnow
from app.schemas import ChangeOp
from app.services.containment_scope import ContainmentBinding, assess, operation_digest


@pytest.fixture
def sample(fixture_env):
    env, lab = fixture_env
    from helpers import scenario_env
    env = scenario_env(env, lab, 1)
    op = ChangeOp(op="remove_iam_binding_member", target="sensitive-bucket", target_type="bucket",
                  role="roles/storage.objectViewer", member=lab.member("reports"))
    strategy = {"strategy_id": "candidate", "applicable": True, "simulation_only": False, "unsafe": False,
                "unknown_outcome": False, "complete_containment": True, "ops": [op.model_dump(mode="json")]}
    binding = ContainmentBinding(scenario_id="scenario", run_id="run", simulation_id="sim", strategy_id="candidate",
                                 project_id=env.project_id, region=env.region, cloud_principal="operator@example.com",
                                 environment_revision=environment_revision(env), evidence_revision="evidence",
                                 threat_context_revision="threat", operation_digest=operation_digest([op]),
                                 targets=frozenset({op.target}), operation_types=frozenset({op.op}),
                                 maximum_disruption=1.0, expires_at=utcnow() + timedelta(minutes=5))
    args = dict(scenario_id="scenario", run_id="run", simulation_id="sim", strategy=strategy,
                recommendation={"strategy_id": "candidate", "kind": "complete"}, cloud_principal="operator@example.com",
                evidence_revision="evidence", threat_context_revision="threat", env=env, lab=lab)
    return binding, args


def test_exact_candidate_passes_necessary_checks(sample):
    binding, args = sample
    assert assess(binding, **args) == {"within_scope": True, "reason": "within_approved_scope", "predicted_disruption": 0.0}


@pytest.mark.parametrize("field,value,reason", [
    ("cloud_principal", "other", "operator_or_lab_changed"),
    ("run_id", "other", "workflow_binding_changed"),
    ("evidence_revision", "new", "context_changed"),
    ("threat_context_revision", "new", "context_changed"),
])
def test_context_changes_fail_closed(sample, field, value, reason):
    binding, args = sample
    args[field] = value
    assert assess(binding, **args)["reason"] == reason


def test_payload_target_expiry_and_uncertainty_are_checked(sample):
    binding, args = sample
    args["strategy"]["ops"][0]["role"] = "roles/owner"
    assert assess(binding, **args)["reason"] == "operations_out_of_scope"
    args["strategy"]["ops"][0]["role"] = "roles/storage.objectViewer"
    assert assess(replace(binding, targets=frozenset()), **args)["reason"] == "operations_out_of_scope"
    assert assess(replace(binding, expires_at=utcnow() - timedelta(seconds=1)), **args)["reason"] == "authorization_expired"
    args["env"].guardrail_visibility = "unavailable"
    assert assess(replace(binding, environment_revision=environment_revision(args["env"])), **args)["reason"] == "authorization_uncertain"


@pytest.mark.parametrize("change", [
    {"applicable": False}, {"simulation_only": True}, {"unsafe": True}, {"unknown_outcome": True},
    {"complete_containment": False}, {"unknown_outcome": None},
])
def test_ineligible_and_unknown_strategies_fail(sample, change):
    binding, args = sample
    args["strategy"].update(change)
    assert assess(binding, **args)["reason"] == "strategy_not_eligible"


def test_disruption_is_recomputed_and_limit_enforced(sample):
    binding, args = sample
    env = args["env"]
    op = ChangeOp(op="remove_iam_binding_member", target="document-service", target_type="cloud_run",
                  role="roles/run.invoker", member=args["lab"].member("document-caller"))
    args["strategy"]["ops"] = [op.model_dump(mode="json")]
    args["strategy"]["disruption"] = 0.0  # ignored; independently recomputed from predicted service dependencies
    binding = replace(binding, operation_digest=operation_digest([op]), targets=frozenset({op.target}), operation_types=frozenset({op.op}), maximum_disruption=0.0)
    result = assess(binding, **args)
    assert result["reason"] == "disruption_exceeds_limit"
    assert assess(replace(binding, maximum_disruption=float("nan")), **args)["reason"] == "disruption_limit_invalid"


def test_protected_target_rejected_even_when_explicitly_bound(sample):
    binding, args = sample
    op = ChangeOp(op="set_service_account_enabled", target="document", target_type="service_account", enabled=False)
    args["strategy"]["ops"] = [op.model_dump(mode="json")]
    binding = replace(binding, operation_digest=operation_digest([op]), targets=frozenset({op.target}),
                      operation_types=frozenset({op.op}))
    assert assess(binding, **args)["reason"] == "operations_invalid"


def test_missing_service_requirements_fail_closed(sample):
    binding, args = sample
    args["env"].services[0].requirements = []
    binding = replace(binding, environment_revision=environment_revision(args["env"]))
    assert assess(binding, **args)["reason"] == "service_outcome_unknown"
