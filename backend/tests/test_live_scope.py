"""The review scope freezes activation only; it grants no live execution."""
import json

from test_live_evidence_observation import gcp  # noqa: F401

SID = "risky_service_account_impersonation"


def _operator(adapter, status="PASS"):
    adapter.validate_operator = lambda: {"status": status, "caller_principal": adapter.lab.sa_email("controller"),
                                         "project_id": adapter.lab.project_id, "detail": "test operator"}


def test_review_scope_freezes_plan_without_authorization_or_mutation(gcp):
    from app.database import session_scope
    from app.models import OperationRow

    client, adapter = gcp
    _operator(adapter)
    verified = client.post("/api/lab/baseline/reverify", json={"reason": "test baseline"})
    assert verified.status_code == 200 and verified.json()["verified"] is True
    response = client.post(f"/api/scenarios/{SID}/live-scope-preview")
    assert response.status_code == 200, response.text
    scope = response.json()
    assert scope["status"] == "REVIEW_ONLY" and scope["authorized"] is False
    assert scope["actual_cloud_changes"] is False and scope["containment_scope"]["status"] == "NOT_AUTHORIZED"
    assert scope["project_id"] == adapter.lab.project_id and scope["region"] == adapter.lab.region
    assert scope["discovery"]["complete"] is True and scope["discovery"]["guardrail_visibility"]
    assert scope["automatic_guardrail_check"]["status"] == "PASS"
    assert scope["scenario_setup"]
    assert not adapter.mutations
    with session_scope() as db:
        operation = db.query(OperationRow).filter_by(kind="scenario_activation_review", reference=SID).one()
        frozen = json.loads(operation.details_json)
        assert operation.status == "PENDING" and frozen["review_scope_id"] == scope["scope_id"]
        assert frozen["op_digest"] == scope["activation_digest"]
        assert frozen["token"] not in response.text
        assert frozen["cloud_principal"] == scope["cloud_principal"]
    # Under the universal workflow a start is accepted, but a review scope is not an authorization: the workflow
    # pauses at WAITING_FOR_ACTIVATION_AUTHORIZATION with zero AWS mutations until an operator authorizes it.
    run = client.post(f"/api/scenarios/{SID}/execute-async", json={"idempotency_key": "review-is-not-approval"})
    assert run.status_code == 202, run.text
    import time
    wf_id = run.json()["workflow_id"]
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wf = client.get(f"/api/workflows/{wf_id}").json()
        if wf["status"] == "WAITING_FOR_AUTHORIZATION" or wf["stage"] == "REPORT_READY":
            break
        time.sleep(0.05)
    assert wf["stage"] == "WAITING_FOR_ACTIVATION_AUTHORIZATION", wf
    assert wf["pending_authorization"]["purpose"] == "scenario_activation"
    assert not adapter.mutations
    assert client.post(f"/api/workflows/{wf_id}/cancel", json={"reason": "test"}).status_code == 200
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline and client.get(f"/api/workflows/{wf_id}").json()["stage"] != "REPORT_READY":
        time.sleep(0.05)
    assert client.get(f"/api/workflows/{wf_id}").json()["status"] == "CANCELLED"
    assert not adapter.mutations
    direct = client.post(f"/api/scenarios/{SID}/run", json={"operation_token": frozen["token"],
                                                             "approved_by": "test", "acknowledge": True})
    assert direct.status_code == 403 and direct.json()["error"]["code"] == "invalid_approval"
    assert not adapter.mutations


def test_review_scope_rejects_unvalidated_operator_and_region(gcp, settings):
    client, adapter = gcp
    _operator(adapter, status="FAIL")
    assert client.post(f"/api/scenarios/{SID}/live-scope-preview").status_code == 412
    _operator(adapter)
    settings.gcp_region = "wrong-region"
    response = client.post(f"/api/scenarios/{SID}/live-scope-preview")
    assert response.status_code == 412
    assert response.json()["error"]["code"] == "discovery_scope_mismatch"
    assert not adapter.mutations


def test_review_discloses_unavailable_guardrails(gcp, monkeypatch):
    client, adapter = gcp
    _operator(adapter)
    discover = adapter.discover
    def uncertain():
        env = discover()
        env.guardrail_visibility = "unavailable"
        env.advisories = ["Organizational guardrails unavailable"]
        return env
    monkeypatch.setattr(adapter, "discover", uncertain)
    response = client.post(f"/api/scenarios/{SID}/live-scope-preview")
    assert response.status_code == 200
    assert response.json()["automatic_guardrail_check"]["status"] == "UNKNOWN"
    assert response.json()["authorized"] is False and not adapter.mutations


def test_review_scope_is_unavailable_in_dry_run(gcp, settings):
    gcp_client, adapter = gcp
    _operator(adapter)
    settings.dry_run = True
    assert gcp_client.post(f"/api/scenarios/{SID}/live-scope-preview").status_code == 409


def test_review_scope_rejects_unsafe_derived_operations_without_freezing(gcp, monkeypatch):
    from app.database import session_scope
    from app.models import OperationRow
    from app.schemas import ChangeOp
    from app.services import scenario_workspace

    client, adapter = gcp
    _operator(adapter)
    original = scenario_workspace._switch_plan

    def unsafe_plan(*args, **kwargs):
        plan = original(*args, **kwargs)
        plan["setup"] = [ChangeOp(op="set_service_account_enabled", target="document", target_type="service_account", enabled=False)]
        return plan

    monkeypatch.setattr(scenario_workspace, "_switch_plan", unsafe_plan)
    response = client.post(f"/api/scenarios/{SID}/live-scope-preview")
    assert response.status_code == 412 and response.json()["error"]["code"] == "activation_scope_rejected"
    with session_scope() as db:
        assert db.query(OperationRow).filter_by(kind="scenario_activation_review").count() == 0
    assert not adapter.mutations


def test_review_scope_requires_live_mode(client):
    assert client.post(f"/api/scenarios/{SID}/live-scope-preview").status_code == 409
