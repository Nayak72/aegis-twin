"""GCP workflow regressions migrated from the legacy cloud-mode tests."""
import json

import pytest
from test_live_evidence_observation import gcp  # noqa: F401


def test_completed_activity_requires_every_predefined_gcp_step_once():
    from app.services.scenario_service import classify_activity, expected_activity_specs, expected_activity_steps

    scenario = {"controlled_activity": [{"identity": "reports", "call": "impersonate_then_firestore_get",
                                          "target_sa": "analytics", "customer_ids": ["CUST001", "CUST002"]}]}
    expected = expected_activity_steps(scenario)
    specs = expected_activity_specs(scenario)
    assert expected == ["GenerateAccessToken analytics", "GetDocument CUST001 (impersonated)", "GetDocument CUST002 (impersonated)"]
    assert specs[0]["service_name"] == "iamcredentials.googleapis.com" and specs[0]["actor_identity"] == "reports"
    assert specs[1]["service_name"] == "firestore.googleapis.com" and specs[1]["actor_identity"] == "analytics"
    completed = [{"step": step, "outcome": "ALLOWED"} for step in expected]
    assert classify_activity(completed, expected)[0] == "EXECUTED"
    assert classify_activity(completed[:1], expected)[0] == "ACTIVITY_PARTIAL"
    assert classify_activity(completed + [completed[0]], expected)[0] == "ACTIVITY_PARTIAL"
    scenario["controlled_activity"][0]["call"] = "unsupported"
    with pytest.raises(ValueError, match="unsupported"):
        expected_activity_steps(scenario)


def test_authorized_setup_evidence_changes_audit_revision_but_not_attack_revision():
    from app.models import IncidentRow
    from app.services.scenario_workspace import audit_evidence_revision, evidence_revision

    attack = {"rule": "R04", "category": "critical_data_access", "event_id": "e1", "time": "t", "root": "reports"}
    setup = {"rule": "R03", "category": "policy_deviation", "event_id": "setup", "time": "t", "root": "reports", "authorized_actor": True}
    def incident(items):
        return IncidentRow(id=1, affected_identity="reports", evidence_json=json.dumps({
            "supporting_event_ids": [item["event_id"] for item in items], "evidence": items}))
    original = incident([attack])
    with_setup = incident([attack, setup])
    with_unexpected = incident([attack, {**setup, "authorized_actor": False}])
    assert evidence_revision(original) == evidence_revision(with_setup)
    assert audit_evidence_revision(original) != audit_evidence_revision(with_setup)
    assert evidence_revision(original) != evidence_revision(with_unexpected)


def test_controlled_setup_can_be_attributed_to_gcp_run():
    from datetime import timedelta
    from app.core.lab_model import utcnow
    from app.services.scenario_workspace import _event_candidates

    class Run:
        run_id, mode = "run-1", "gcp"
    now = utcnow()
    runs = [(Run(), {"affected_identity": "reports"}, {"reports"}, set(), now - timedelta(minutes=1), None)]
    event = {"actor_identity": "controller", "target_identity": "reports", "classification": "controlled_setup"}
    assert _event_candidates(event, now, runs)[0] == ["run-1"]
    assert _event_candidates({**event, "classification": "observed"}, now, runs)[0] == []


def test_missing_gcp_setup_results_prevent_controlled_activity(gcp, monkeypatch):
    from app.schemas import ScenarioRunRequest
    from app.services import scenario_service
    from app.services.runtime import get_runtime

    _, adapter = gcp
    monkeypatch.setattr(adapter, "apply_changes", lambda *_args, **_kwargs: [])
    result = scenario_service.run(get_runtime(), "excessive_storage_access",
                                  ScenarioRunRequest(approved_by="tester", acknowledge=True),
                                  run_id="missing-setup-results", preconsumed=True)
    assert result["status"] == "SETUP_FAILED"
    assert result["partially_applied"] == "unknown"
    assert not result.get("activity_results")
