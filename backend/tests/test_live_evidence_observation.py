"""Persistent evidence observation does not start or mutate an AWS scenario."""
import threading
import time

from test_v3_safety import aws  # noqa: F401

from app.database import session_scope
from app.models import EvidenceObservationRow, ScenarioRunRow
from app.services import live_evidence_observation

SID = "excessive_s3_access"


def _active():
    with session_scope() as db:
        db.add(ScenarioRunRow(run_id="observation-run", scenario_id=SID, status="WAITING_FOR_EVIDENCE",
                              active=True, archived=False, mode="aws"))


def test_persisted_observer_is_idempotent_and_does_not_mutate(aws, monkeypatch, settings):
    client, adapter = aws
    settings.live_evidence_timeout_seconds, settings.live_evidence_poll_seconds = 90, 3
    _active()
    entered, release = threading.Event(), threading.Event()
    def wait(scenario_id, run_id, **kwargs):
        assert kwargs["timeout_seconds"] == 90 and kwargs["poll_seconds"] == 3
        kwargs["on_progress"]({"ready": False, "reason": "detection_pending"})
        entered.set()
        assert release.wait(5)
        return {"status": "READY", "readiness": {"ready": True, "reason": "live_detection_evidence_present"}}
    monkeypatch.setattr(live_evidence_observation.live_evidence_wait, "wait_for_evidence", wait)
    body = {"run_id": "observation-run", "idempotency_key": "observe-test-1"}
    try:
        response = client.post(f"/api/scenarios/{SID}/evidence-observations", json=body)
        assert response.status_code == 202, response.text
        oid = response.json()["observation_id"]
        assert entered.wait(3)
        assert client.post(f"/api/scenarios/{SID}/evidence-observations", json=body).json()["observation_id"] == oid
        concurrent = client.post(f"/api/scenarios/{SID}/evidence-observations",
                                 json={"run_id": "observation-run", "idempotency_key": "observe-test-2"})
        assert concurrent.status_code == 409 and concurrent.json()["error"]["code"] == "observation_in_progress"
        latest = client.get(f"/api/scenarios/{SID}/evidence-observations/latest", params={"run_id": "observation-run"}).json()["observation"]
        assert latest["observation_id"] == oid and latest["readiness"]["reason"] == "detection_pending"
        assert latest["timeout_seconds"] == 90 and latest["poll_seconds"] == 3
    finally:
        release.set()
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        current = client.get(f"/api/scenarios/evidence-observations/{oid}").json()
        if current["status"] != "RUNNING":
            break
        time.sleep(0.02)
    assert current["status"] == "READY" and not adapter.mutations
    conflict = client.post(f"/api/scenarios/{SID}/evidence-observations",
                           json={"run_id": "other-run", "idempotency_key": "observe-test-1"})
    assert conflict.status_code == 409 and conflict.json()["error"]["code"] == "idempotency_conflict"


def test_interrupted_observation_does_not_resume_or_overwrite(aws):
    client, adapter = aws
    _active()
    with session_scope() as db:
        db.add(EvidenceObservationRow(id="interrupted", idempotency_key="observation-interrupted", scenario_id=SID,
                                      run_id="observation-run", status="RUNNING", details_json="{}"))
    live_evidence_observation.reconcile_interrupted()
    live_evidence_observation._record("interrupted", status="READY", result={"ready": True})
    result = client.post(f"/api/scenarios/{SID}/evidence-observations",
                         json={"run_id": "observation-run", "idempotency_key": "observation-interrupted"})
    assert result.status_code == 202 and result.json()["status"] == "INTERRUPTED"
    assert not adapter.mutations


def test_observation_rejects_fixture_mode(client):
    assert client.post(f"/api/scenarios/{SID}/evidence-observations",
                       json={"run_id": "missing", "idempotency_key": "fixture-observation"}).status_code == 409


def test_observation_requires_active_live_run(aws):
    client, adapter = aws
    response = client.post(f"/api/scenarios/{SID}/evidence-observations",
                           json={"run_id": "missing", "idempotency_key": "missing-observation"})
    assert response.status_code == 409 and response.json()["error"]["code"] == "active_aws_run_required"
    assert not adapter.mutations
