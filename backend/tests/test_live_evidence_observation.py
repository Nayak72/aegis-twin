"""Persistent evidence observation does not start or mutate a GCP scenario."""
import threading
import time

import pytest
from fastapi.testclient import TestClient

from test_phase7_mocked_gcp_e2e import ScriptedGcpWorkflowAdapter, _gcp_settings

from app.database import session_scope
from app.models import EvidenceObservationRow, ScenarioRunRow
from app.services import live_evidence_observation

SID = "excessive_storage_access"


@pytest.fixture
def gcp(settings, tmp_path):
    from app.main import create_app
    from app.services import auth_service

    configured = _gcp_settings(tmp_path)
    vars(settings).update(vars(configured))
    auth_service.clear_rate_limits_for_tests()
    adapter = ScriptedGcpWorkflowAdapter(settings)
    with TestClient(create_app(settings, adapter=adapter), headers={"X-AegisTwin-Client": "test"}) as client:
        login = client.post("/api/auth/login", json={"operator_name": "test", "secret": settings.operator_secret})
        assert login.status_code == 200
        client.headers["X-AegisTwin-CSRF"] = login.json()["csrf_token"]
        yield client, adapter


def _active():
    with session_scope() as db:
        db.add(ScenarioRunRow(run_id="observation-run", scenario_id=SID, status="WAITING_FOR_EVIDENCE",
                              active=True, archived=False, mode="gcp"))


def test_persisted_observer_is_idempotent_and_does_not_mutate(gcp, monkeypatch, settings):
    client, adapter = gcp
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


def test_interrupted_observation_does_not_resume_or_overwrite(gcp):
    client, adapter = gcp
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


def test_observation_requires_active_live_run(gcp):
    client, adapter = gcp
    response = client.post(f"/api/scenarios/{SID}/evidence-observations",
                           json={"run_id": "missing", "idempotency_key": "missing-observation"})
    assert response.status_code == 409 and response.json()["error"]["code"] == "active_gcp_run_required"
    assert not adapter.mutations
