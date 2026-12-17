"""Live workflow evidence checks are read-only and reject ambiguous provenance."""
import json
import threading

import pytest

from app.database import session_scope
from app.models import EventRow, IncidentRow, ScenarioRunRow, utcnow
from app.services.live_evidence_gate import readiness


def completed_activity(*request_ids, source="storage.googleapis.com", event_name="storage.objects.get", actor="lab-user"):
    return json.dumps({"activity_status": "EXECUTED", "activity_requests": [
        {"step": "test", "outcome": "ALLOWED", "request_id": request_id, "event_source": source,
         "event_name": event_name, "actor_identity": actor} for request_id in request_ids]})


def test_requires_active_matching_gcp_run_and_live_support(client):
    now = utcnow()
    scenario, run_id = "excessive_storage_access", "gate-test"
    assert readiness(scenario, run_id)["reason"] == "active_gcp_run_required"
    with session_scope() as db:
        incident = IncidentRow(title="test", scenario_id=scenario, run_id=run_id, affected_identity="lab-user",
                               severity="HIGH", severity_score=80, status="DETECTED", mode="gcp", detected_at=now,
                               evidence_json=json.dumps({"scenario_id": scenario, "supporting_event_ids": ["event-1"]}), mitre_json="[]")
        db.add(incident)
        db.flush()
        db.add(ScenarioRunRow(run_id=run_id, scenario_id=scenario, status="DETECTED", active=True, archived=False,
                              mode="gcp", incident_id=incident.id, details_json=completed_activity("req-1")))
        db.add(EventRow(event_id="event-1", run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                        event_source="storage.googleapis.com", event_name="storage.objects.get", actor_identity="lab-user", outcome="success",
                        normalized_data_json='{"request_id":"req-1"}', data_source="replay"))
    assert readiness(scenario, run_id)["reason"] == "live_attributed_support_required"
    with session_scope() as db:
        event = db.query(EventRow).filter_by(event_id="event-1").one()
        event.data_source = "live"
        event.run_id = "other-run"
    assert readiness(scenario, run_id)["reason"] == "live_attributed_support_required"
    with session_scope() as db:
        db.query(EventRow).filter_by(event_id="event-1").one().run_id = run_id
    assert readiness(scenario, run_id)["ready"] is True
    with session_scope() as db:
        incident = db.query(IncidentRow).filter_by(run_id=run_id).one()
        incident.evidence_json = json.dumps({"scenario_id": scenario, "supporting_event_ids": ["event-1", "missing"]})
    assert readiness(scenario, run_id)["reason"] == "live_attributed_support_required"
    with session_scope() as db:
        db.query(ScenarioRunRow).filter_by(run_id=run_id).one().active = False
    assert readiness(scenario, run_id)["reason"] == "active_gcp_run_required"


@pytest.mark.parametrize("evidence", ["invalid-json", "[]", "{}", '{"supporting_event_ids": []}',
                                        '{"supporting_event_ids": [null]}'])
def test_rejects_missing_or_malformed_support(client, evidence):
    now = utcnow()
    with session_scope() as db:
        incident = IncidentRow(title="test", scenario_id="excessive_storage_access", run_id="gate-malformed",
                               affected_identity="lab-user", severity="HIGH", severity_score=80, status="DETECTED",
                               mode="gcp", detected_at=now, evidence_json=evidence, mitre_json="[]")
        db.add(incident)
        db.flush()
        db.add(ScenarioRunRow(run_id="gate-malformed", scenario_id="excessive_storage_access", status="DETECTED",
                              active=True, archived=False, mode="gcp", incident_id=incident.id,
                              details_json=completed_activity("req-1")))
    assert readiness("excessive_storage_access", "gate-malformed")["reason"] == "supporting_event_ids_required"


def test_all_same_identity_followup_detections_require_live_attributed_evidence(client):
    now = utcnow()
    scenario, run_id = "risky_service_account_impersonation", "gate-followup"
    with session_scope() as db:
        def incident(identity, event, mode="gcp", scenario_id=scenario):
            row = IncidentRow(title="test", scenario_id=scenario_id, run_id=run_id, affected_identity=identity,
                              severity="HIGH", severity_score=80, status="DETECTED", mode=mode, detected_at=now,
                              evidence_json=json.dumps({"scenario_id": scenario_id, "supporting_event_ids": [event]}), mitre_json="[]")
            db.add(row)
            db.flush()
            return row
        primary = incident("lab-reports-user", "primary")
        incident("lab-reports-user", "followup")
        incident("different-identity", "not-in-context", mode="fixture")
        db.add(ScenarioRunRow(run_id=run_id, scenario_id=scenario, status="DETECTED", active=True, archived=False,
                              mode="gcp", incident_id=primary.id, details_json=completed_activity("req-primary", "req-followup",
                                  source="iamcredentials.googleapis.com", event_name="iam.serviceAccounts.getAccessToken", actor="lab-reports-user")))
        for eid, source in [("primary", "live"), ("followup", "replay")]:
            db.add(EventRow(event_id=eid, run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                            event_source="iamcredentials.googleapis.com", event_name="iam.serviceAccounts.getAccessToken", actor_identity="lab-reports-user", outcome="success",
                            normalized_data_json=json.dumps({"request_id": f"req-{eid}"}), data_source=source))
    assert readiness(scenario, run_id)["reason"] == "live_attributed_support_required"
    with session_scope() as db:
        db.query(EventRow).filter_by(event_id="followup").one().data_source = "live"
    result = readiness(scenario, run_id)
    assert result["ready"] and result["supporting_event_ids"] == ["followup", "primary"]
    assert len(result["incident_ids"]) == 2
    with session_scope() as db:
        followup = db.query(IncidentRow).filter_by(run_id=run_id, affected_identity="lab-reports-user").order_by(IncidentRow.id.desc()).first()
        followup.scenario_id = "excessive_storage_access"
    assert readiness(scenario, run_id)["reason"] == "matching_detection_required"


@pytest.mark.parametrize("status", [None, "ACTIVITY_PARTIAL", "ACTIVITY_FAILED", "SETUP_FAILED"])
def test_incomplete_or_unrecorded_activity_is_not_ready(client, status):
    with session_scope() as db:
        db.add(ScenarioRunRow(run_id="gate-activity", scenario_id="excessive_storage_access", status="DETECTED", active=True,
                              archived=False, mode="gcp", details_json=json.dumps({"activity_status": status})))
    assert readiness("excessive_storage_access", "gate-activity")["reason"] == "complete_activity_required"


def test_activity_calls_require_distinct_live_correlated_events(client):
    now = utcnow()
    scenario, run_id = "excessive_storage_access", "gate-correlation"
    with session_scope() as db:
        incident = IncidentRow(title="test", scenario_id=scenario, run_id=run_id, affected_identity="lab-user", severity="HIGH",
                               severity_score=80, status="DETECTED", mode="gcp", detected_at=now,
                               evidence_json=json.dumps({"scenario_id": scenario, "supporting_event_ids": ["support"]}), mitre_json="[]")
        db.add(incident)
        db.flush()
        db.add(ScenarioRunRow(run_id=run_id, scenario_id=scenario, status="DETECTED", active=True, archived=False,
                              mode="gcp", incident_id=incident.id, details_json=completed_activity("a", "b")))
        db.add(EventRow(event_id="support", run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                        event_source="storage.googleapis.com", event_name="storage.objects.get", actor_identity="lab-user", outcome="success",
                        normalized_data_json='{"request_id":"a"}', data_source="live"))
    result = readiness(scenario, run_id)
    assert result["reason"] == "activity_events_pending" and result["matched_count"] == 1
    endpoint = client.get(f"/api/scenarios/{scenario}/live-evidence-readiness", params={"run_id": run_id})
    assert endpoint.status_code == 200 and endpoint.json()["reason"] == "activity_events_pending"
    assert endpoint.json()["matched_count"] == 1 and endpoint.json()["run_id"] == run_id
    with session_scope() as db:
        db.add(EventRow(event_id="second", run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                        event_source="storage.googleapis.com", event_name="storage.objects.get", actor_identity="lab-user", outcome="success",
                        normalized_data_json='{"request_id":"b"}', data_source="replay"))
    assert readiness(scenario, run_id)["reason"] == "activity_events_pending"
    with session_scope() as db:
        event = db.query(EventRow).filter_by(event_id="second").one()
        event.data_source = "live"
        event.actor_identity = "wrong-user"
    assert readiness(scenario, run_id)["reason"] == "activity_events_pending"
    with session_scope() as db:
        event = db.query(EventRow).filter_by(event_id="second").one()
        event.actor_identity = "lab-user"
        event.event_source = "run.googleapis.com"
    assert readiness(scenario, run_id)["reason"] == "activity_events_pending"
    with session_scope() as db:
        db.query(EventRow).filter_by(event_id="second").one().event_source = "storage.googleapis.com"
    assert readiness(scenario, run_id)["ready"]
    with session_scope() as db:
        incident = db.query(IncidentRow).filter_by(run_id=run_id).one()
        incident.evidence_json = json.dumps({"scenario_id": "risky_service_account_impersonation", "supporting_event_ids": ["support"]})
    assert readiness(scenario, run_id)["reason"] == "detection_classification_mismatch"
    with session_scope() as db:
        db.query(ScenarioRunRow).filter_by(run_id=run_id).one().details_json = completed_activity("a", "a")
    assert readiness(scenario, run_id)["reason"] == "activity_request_ids_required"


def test_trusted_cloud_run_application_event_is_accepted(client):
    now = utcnow()
    scenario, run_id = "unauthorized_cloud_run_invocation", "gate-cloud-run"
    with session_scope() as db:
        incident = IncidentRow(title="test", scenario_id=scenario, run_id=run_id, affected_identity="lab-user", severity="HIGH",
                               severity_score=80, status="DETECTED", mode="gcp", detected_at=now,
                               evidence_json=json.dumps({"scenario_id": scenario, "supporting_event_ids": ["run-event"]}), mitre_json="[]")
        db.add(incident)
        db.flush()
        db.add(ScenarioRunRow(run_id=run_id, scenario_id=scenario, status="DETECTED", active=True, archived=False,
                              mode="gcp", incident_id=incident.id, details_json=completed_activity("run-request",
                                  source="run.googleapis.com", event_name="run.routes.invoke")))
        db.add(EventRow(event_id="run-event", run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                        event_source="run.googleapis.com", event_name="document_service.process", actor_identity="lab-user",
                        outcome="success", normalized_data_json='{"request_id":"run-request"}', data_source="live"))
    assert readiness(scenario, run_id)["ready"]


def test_readiness_endpoint_requires_run_and_known_scenario(client):
    assert client.get("/api/scenarios/excessive_storage_access/live-evidence-readiness").status_code == 422
    assert client.get("/api/scenarios/unknown/live-evidence-readiness", params={"run_id": "r"}).status_code == 404


def test_waiter_observes_new_database_evidence_without_blocking_ingestion(client):
    from app.services.live_evidence_wait import wait_for_evidence

    now = utcnow()
    scenario, run_id = "excessive_storage_access", "gate-delivery"
    with session_scope() as db:
        db.add(ScenarioRunRow(run_id=run_id, scenario_id=scenario, status="WAITING_FOR_EVIDENCE", active=True,
                              archived=False, mode="gcp", details_json=completed_activity("activity-req")))
    entered = threading.Event()
    output = []
    worker = threading.Thread(target=lambda: output.append(wait_for_evidence(
        scenario, run_id, timeout_seconds=5, poll_seconds=0.05, on_progress=lambda _: entered.set())), daemon=True)
    worker.start()
    try:
        assert entered.wait(2)
        with session_scope() as db:
            incident = IncidentRow(title="test", scenario_id=scenario, run_id=run_id, affected_identity="lab-user",
                                   severity="HIGH", severity_score=80, status="DETECTED", mode="gcp", detected_at=now,
                                   evidence_json=json.dumps({"scenario_id": scenario, "supporting_event_ids": ["event"]}), mitre_json="[]")
            db.add(incident)
            db.flush()
            db.query(ScenarioRunRow).filter_by(run_id=run_id).one().incident_id = incident.id
            db.add(EventRow(event_id="event", run_id=run_id, scenario_id=scenario, event_time=now, received_at=now,
                            event_source="storage.googleapis.com", event_name="storage.objects.get", actor_identity="lab-user", outcome="success",
                            normalized_data_json='{"request_id":"activity-req"}', data_source="live"))
        worker.join(3)
        assert not worker.is_alive() and output[0]["status"] == "READY"
    finally:
        worker.join(6)
