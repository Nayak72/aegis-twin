from datetime import datetime, timezone

from app.core.simulator import IncidentContext, analyze_environment
from app.core.verification import verify
from fakes import ScriptedProbeAdapter
from helpers import scenario_env

NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


def _setup(fixture_env, n=3):
    env, lab = fixture_env
    e = scenario_env(env, lab, n)
    ctx = IncidentContext(1, "lab-reports-user", [], set(), NOW)
    before, _ = analyze_environment(e, ctx)
    predicted = {"critical_after": [], "disruption": 0.0, "services_affected": [], "complete_containment": True}
    return env, e, ctx, before, predicted


def test_expected_denial_and_services_preserved(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "ACCESS_DENIED", "reporting-service": "ALLOWED", "document-service": "ALLOWED"})
    r = verify(a, baseline, ctx, before, predicted, 0, 0, "fixture")
    assert r["security_objective"] == "PASS" and r["document_service"] == "PASS" and r["reporting_service"] == "PASS"
    assert r["actual_disruption"] == 0 and r["prediction_matched"] == "PASS"
    assert "simulated" in r["note"] and "real outage" not in r["note"]


def test_unexpected_remaining_access(fixture_env):
    _, still_bad, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "ALLOWED", "reporting-service": "ALLOWED", "document-service": "ALLOWED"})
    r = verify(a, still_bad, ctx, before, predicted, 1, 0, "fixture")
    assert r["security_objective"] == "FAIL" and r["critical_assets_still_reachable"]
    assert r["prediction_matched"] == "FAIL"


def test_legitimate_service_disrupted_reported(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "ACCESS_DENIED", "reporting-service": "ALLOWED", "document-service": "ACCESS_DENIED"})
    r = verify(a, baseline, ctx, before, predicted, 0, 0, "fixture")
    assert r["document_service"] == "FAIL" and r["actual_disruption"] == 0.8
    assert r["prediction_matched"] == "FAIL"  # predicted no outage


def test_unknown_when_test_credentials_unavailable(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "NO_TEST_CREDENTIALS", "reporting-service": "NO_TEST_CREDENTIALS",
                              "document-service": "NO_TEST_CREDENTIALS"})
    r = verify(a, baseline, ctx, before, predicted, 0, 0, "aws")
    assert r["security_objective"] == "UNKNOWN" and r["availability_status"] == "UNKNOWN"
    assert r["actual_disruption"] is None and r["verification_confidence"] == "Low"


def test_network_failure_not_containment(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "NETWORK_ERROR", "reporting-service": "ALLOWED", "document-service": "ALLOWED"})
    r = verify(a, baseline, ctx, before, predicted, 2, 0, "aws")
    assert r["security_objective"] == "UNKNOWN"
    assert r["security_checks"][0]["attempts"] == 3  # bounded retries


def test_lambda_function_error_is_not_successful_invocation_containment(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "FUNCTION_ERROR", "reporting-service": "ALLOWED", "document-service": "ALLOWED"})
    r = verify(a, baseline, ctx, before, predicted, 0, 0, "aws")
    assert r["security_checks"][0]["outcome"] == "FUNCTION_ERROR"
    assert r["security_checks"][0]["status"] == "FAIL"
    assert r["security_objective"] == "FAIL"


def test_credential_rejection_counts_as_prevention(fixture_env):
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    a = ScriptedProbeAdapter({"invoke": "INVALID_CREDENTIAL", "reporting-service": "ALLOWED", "document-service": "ALLOWED"})
    assert verify(a, baseline, ctx, before, predicted, 0, 0, "aws")["security_objective"] == "PASS"


class FlappingProbeAdapter:
    """Per-key outcome sequences, as seen while an IAM change propagates (endpoints briefly disagree)."""

    def __init__(self, sequences):
        self.sequences = {k: list(v) for k, v in sequences.items()}

    def probe(self, spec):
        from app.adapters.fixture import ProbeResult

        seq = self.sequences[spec.get("service") or spec["kind"]]
        outcome = seq.pop(0) if len(seq) > 1 else seq[0]
        return ProbeResult(outcome, "scripted", source="test")


def test_stale_allowed_during_propagation_does_not_hide_predicted_outage(fixture_env):
    """Live Scenario 4: the Document Service probe saw DENIED -> ALLOWED (stale endpoint) -> DENIED. The single stale
    'allowed' used to end the retries and report the service as working, hiding the real, predicted outage."""
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    doc_name = next(s.name for s in baseline.services if s.id == "document-service")
    predicted = {**predicted, "disruption": 0.8, "services_affected": [doc_name]}
    a = FlappingProbeAdapter({"invoke": ["ALLOWED", "ACCESS_DENIED", "ACCESS_DENIED"],
                              "reporting-service": ["ALLOWED"],
                              "document-service": ["ACCESS_DENIED", "ALLOWED", "ACCESS_DENIED", "ACCESS_DENIED"]})
    r = verify(a, baseline, ctx, before, predicted, 6, 0, "aws")
    assert r["document_service"] == "FAIL" and r["actual_disruption"] == 0.8
    assert r["prediction_matched"] == "PASS"
    assert r["security_objective"] == "PASS"


def test_wrong_prediction_is_still_reported_after_retries(fixture_env):
    """Settling only waits for propagation: if the service really keeps working, that is what gets reported."""
    baseline, _, ctx, before, predicted = _setup(fixture_env)
    doc_name = next(s.name for s in baseline.services if s.id == "document-service")
    predicted = {**predicted, "disruption": 0.8, "services_affected": [doc_name]}
    a = FlappingProbeAdapter({"invoke": ["ACCESS_DENIED"], "reporting-service": ["ALLOWED"], "document-service": ["ALLOWED"]})
    r = verify(a, baseline, ctx, before, predicted, 3, 0, "aws")
    assert r["document_service"] == "PASS" and r["prediction_matched"] == "FAIL"
    assert r["service_checks"][1]["attempts"] == 4  # waited for the predicted outage, then reported what it saw
