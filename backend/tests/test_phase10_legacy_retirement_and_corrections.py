"""Phase 10 + final corrections: legacy bypass prevention, rehearsal retirement, ownership eligibility matrix,
VALIDATING_ACTIVATION_AUTHORIZATION, and Organizations ListRoots / read-profile validation.

Offline only: fixture adapter and in-memory fakes; never contacts AWS.
"""
from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from app.database import session_scope
from app.errors import ServiceError
from app.main import create_app
from app.models import LabMutationLockRow, LabWorkflowReservationRow
from app.services import workflow_models

SID = "excessive_storage_access"
LEGACY_STEPS = [
    ("post", f"/api/scenarios/{SID}/run", {}),
    ("post", f"/api/scenarios/{SID}/analyze", {}),
    ("post", f"/api/scenarios/{SID}/simulate", {}),
    ("post", f"/api/scenarios/{SID}/approve", {"run_id": "r", "simulation_id": "s", "strategy_id": "x", "approved_by": "a", "acknowledge": True}),
    ("post", f"/api/scenarios/{SID}/remediate", {"action_id": 1, "approval_token": "t" * 16, "binding": {}}),
    ("post", f"/api/scenarios/{SID}/verify", {}),
    ("post", "/api/incidents/1/approve", {"strategy_id": "x", "approved_by": "a", "acknowledge": True}),
    ("post", "/api/incidents/1/remediate", {"action_id": 1, "approval_token": "t" * 16}),
    ("post", "/api/incidents/1/verify", {}),
]


@pytest.fixture
def default_client(settings, monkeypatch):
    """The production default: the legacy diagnostic switch is OFF."""
    monkeypatch.delenv("AEGIS_LEGACY_INCIDENT_WORKFLOW", raising=False)
    settings.legacy_incident_workflow = False
    with TestClient(create_app(settings), headers={"X-AegisTwin-Client": "tests"}) as c:
        yield c


def test_manual_step_endpoints_refuse_by_default(default_client):
    for method, url, body in LEGACY_STEPS:
        r = getattr(default_client, method)(url, json=body)
        assert r.status_code in (409, 422), (url, r.status_code, r.text)
        if r.status_code == 409:
            assert r.json()["error"]["code"] == "use_universal_workflow", (url, r.text)


def test_rehearsal_routes_are_gone(default_client):
    for method, url in [("post", f"/api/scenarios/{SID}/rehearsal"), ("post", f"/api/scenarios/{SID}/rehearsal-async"),
                        ("get", f"/api/scenarios/{SID}/rehearsals"), ("get", "/api/scenarios/rehearsals/rh-1")]:
        r = getattr(default_client, method)(url, **({"json": {"idempotency_key": "rehearsal-key-1"}} if method == "post" else {}))
        assert r.status_code == 410 and r.json()["error"]["code"] == "rehearsal_retired", url
    assert default_client.get("/api/scenarios/workflows/latest", params={"mode": "aws_rehearsal"}).status_code == 422


def test_diagnostic_steps_cannot_bypass_an_active_reservation(client):
    """Even with the diagnostic switch on, an active reservation (workflow waiting) or mutation lock refuses them."""
    from app.services.runtime import get_runtime

    env_id = get_runtime().settings.environment_id
    with session_scope() as db:
        db.add(LabWorkflowReservationRow(environment_id=env_id, owner_kind="workflow", owner_id="wf-waiting",
                                         scenario_id=SID, holder_id="t", fencing_token=1, status="ACTIVE"))
    r = client.post(f"/api/scenarios/{SID}/run", json={})
    assert r.status_code == 409 and r.json()["error"]["code"] == "workflow_in_progress"
    r = client.post(f"/api/scenarios/{SID}/execute-async", json={"idempotency_key": "blocked-by-reservation"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "workflow_in_progress"
    rb = client.post(f"/api/scenarios/{SID}/rollback", json={"run_id": "x", "operation_token": "t" * 16, "approved_by": "a", "acknowledge": True})
    assert rb.status_code == 409 and rb.json()["error"]["code"] == "workflow_in_progress"
    ctx = client.get("/api/lab/context").json()
    assert ctx["mutation_eligibility"]["can_start_workflow"] is False
    assert ctx["mutation_eligibility"]["blockers"]["workflow_start"] == "workflow_in_progress"
    with session_scope() as db:
        db.delete(db.get(LabWorkflowReservationRow, env_id))
        from datetime import timedelta
        from app.core.lab_model import utcnow
        db.add(LabMutationLockRow(environment_id=env_id, owner_id="rst-x", operation="restoring", holder_id="t", fencing_token=2,
                                  expires_at=utcnow() + timedelta(minutes=5)))
    r = client.post(f"/api/scenarios/{SID}/execute-async", json={"idempotency_key": "blocked-by-lock-0001"})
    assert r.status_code == 409 and r.json()["error"]["code"] == "mutation_in_progress"


def test_rollback_without_containment_is_refused_by_matrix(client):
    r = client.post(f"/api/scenarios/{SID}/rollback", json={"run_id": "none", "operation_token": "t" * 16, "approved_by": "a", "acknowledge": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "nothing_to_rollback"


def test_fixture_workflow_traverses_validating_activation_authorization(client):
    wf = client.post(f"/api/scenarios/{SID}/execute", json={"idempotency_key": "activation-gate-fixture"}).json()
    assert wf["status"] == "COMPLETED" and wf["stage"] == "REPORT_READY"
    st = wf["stage_states"]
    assert st["WAITING_FOR_ACTIVATION_AUTHORIZATION"]["status"] == "SKIPPED"
    assert st["VALIDATING_ACTIVATION_AUTHORIZATION"]["status"] == "COMPLETED"
    assert st["RESTORING_BASELINE"]["status"] == "COMPLETED"
    assert wf["progress_pct"] == 100


def test_activation_transition_graph_requires_revalidation():
    with pytest.raises(ValueError):
        workflow_models.validate_stage_transition("WAITING_FOR_ACTIVATION_AUTHORIZATION", "RESTORING_BASELINE")
    with pytest.raises(ValueError):
        workflow_models.validate_stage_transition("VALIDATING_ENVIRONMENT", "RESTORING_BASELINE")
    with pytest.raises(ValueError):
        workflow_models.validate_stage_transition("WAITING_FOR_CONTAINMENT_AUTHORIZATION", "EXECUTING_CONTAINMENT")
    workflow_models.validate_stage_transition("WAITING_FOR_ACTIVATION_AUTHORIZATION", "VALIDATING_ACTIVATION_AUTHORIZATION")
    workflow_models.validate_stage_transition("VALIDATING_ACTIVATION_AUTHORIZATION", "RESTORING_BASELINE")
    workflow_models.validate_stage_transition("VALIDATING_ACTIVATION_AUTHORIZATION", "WAITING_FOR_ACTIVATION_AUTHORIZATION")


def test_progress_counts_only_completed_or_skipped_stages():
    st = workflow_models.initial_stage_states()
    assert workflow_models.compute_progress_pct(st, "RUNNING") == 0
    st["VALIDATING_ENVIRONMENT"]["status"] = "COMPLETED"
    st["WAITING_FOR_ACTIVATION_AUTHORIZATION"]["status"] = "SKIPPED"
    assert workflow_models.compute_progress_pct(st, "RUNNING") == round(100 * 2 / len(workflow_models.WORKFLOW_STAGES))


# GCP ancestry and deny-policy visibility.
@pytest.mark.parametrize(("parent", "visibility", "levels"), [
    ("", "standalone_no_org", ["project"]),
    ("organizations/456", "unknown", ["organization", "project"]),
    ("folders/456", "unknown", ["folder", "project"]),
])
def test_project_ancestry_preserves_visibility(monkeypatch, parent, visibility, levels):
    from types import SimpleNamespace
    from google.cloud import resourcemanager_v3
    from app.adapters.gcp_discovery import _discover_cloud_asset_ancestry

    class Projects:
        def __init__(self, **kwargs):
            pass
        def get_project(self, **kwargs):
            return SimpleNamespace(name="projects/123", parent=parent)

    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", Projects)
    hierarchy, observed = _discover_cloud_asset_ancestry(None, "test-project", [])
    assert observed == visibility
    assert [node.level_type for node in hierarchy] == levels
    if parent:
        assert not hierarchy[0].iam_readable and not hierarchy[0].ancestry_complete


@pytest.mark.parametrize(("status", "readable"), [(404, False), (403, False), (503, False)])
def test_deny_policy_visibility_distinguishes_absent_from_unreadable(monkeypatch, status, readable):
    from types import SimpleNamespace
    from google.auth.transport import requests as auth_requests
    from app.adapters.gcp_discovery import _discover_deny_policies

    class Session:
        def __init__(self, creds):
            pass
        def get(self, url, timeout):
            assert "projects%2F123" in url
            return SimpleNamespace(status_code=status)

    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    warnings = []
    policies, observed = _discover_deny_policies(None, "123", warnings)
    assert policies == [] and observed is readable
    assert bool(warnings) is (not readable)


def test_readable_deny_policy_preserves_rules(monkeypatch):
    from types import SimpleNamespace
    from google.auth.transport import requests as auth_requests
    from app.adapters.gcp_discovery import _discover_deny_policies

    class Session:
        def __init__(self, creds):
            pass
        def get(self, url, timeout):
            body = {"policies": [{"name": "policies/lab", "rules": [{"denyRule": {
                "deniedPrincipals": ["principalSet://goog/public:all"],
                "deniedPermissions": ["storage.googleapis.com/objects.get"],
            }}]}]}
            return SimpleNamespace(status_code=200, json=lambda: body)

    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    policies, readable = _discover_deny_policies(None, "123", [])
    assert readable and policies[0].rules[0].denied_permissions == ["storage.googleapis.com/objects.get"]


# ------------------------------------------------------------------ consumed-authorization revalidation
def test_revalidate_consumed_authorization_fails_closed(tmp_path):
    from datetime import timedelta

    from app.config import Settings
    from app.core.lab_model import utcnow
    from app.models import OperatorSessionRow, WorkflowAuthorizationRow
    from app.services import auth_service, lab_controller
    from app.services.runtime import get_runtime
    from test_phase3_controller_and_auth import _gcp_settings, _DummyGcpAdapter

    cfg = _gcp_settings(tmp_path, operator_secret="op-pass")
    with TestClient(create_app(cfg, adapter=_DummyGcpAdapter(cfg)), headers={"X-AegisTwin-Client": "tests"}):
        rt = get_runtime()
        from app.models import ScenarioWorkflowRow
        with session_scope() as db:
            db.add(ScenarioWorkflowRow(id="wf-1", environment_id=cfg.environment_id, idempotency_key="k-wf-1",
                                       scenario_id=SID, mode="gcp", status="RUNNING", stage="ACTIVATING_SCENARIO"))
            db.flush()
            db.add(OperatorSessionRow(id="s-ok", token_hash="a" * 64, csrf_token_hash="c" * 64, operator_name="alice",
                                      auth_method="shared_operator_secret", expires_at=utcnow() + timedelta(hours=1)))
            db.add(WorkflowAuthorizationRow(
                id="auth-act", environment_id=cfg.environment_id, workflow_id="wf-1", purpose="scenario_activation",
                project_id=cfg.gcp_project_id, region=cfg.gcp_region, operator_name="alice", cloud_principal=cfg.controller_service_account,
                approved_by="alice", auth_method="shared_operator_secret", activation_digest="dig-1",
                environment_revision="e", session_revision="s", status="CONSUMED", expires_at=utcnow() + timedelta(minutes=5)))
        ctx = auth_service.OperatorContext(True, "alice", "shared_operator_secret", "s-ok", False)
        lab_controller.revalidate_consumed_authorization(rt, auth_id="auth-act", workflow_id="wf-1",
                                                         purpose="scenario_activation", operator_ctx=ctx, expected_digest="dig-1")
        for kwargs, code in [
            ({"expected_digest": "dig-OTHER"}, "authorization_digest_mismatch"),
            ({"workflow_id": "wf-2"}, "authorization_required"),
            ({"auth_id": None}, "authorization_required"),
        ]:
            args = {"auth_id": "auth-act", "workflow_id": "wf-1", "purpose": "scenario_activation", "operator_ctx": ctx,
                    "expected_digest": "dig-1", **kwargs}
            with pytest.raises(ServiceError) as exc:
                lab_controller.revalidate_consumed_authorization(rt, **args)
            assert exc.value.code == code
        with session_scope() as db:
            db.get(WorkflowAuthorizationRow, "auth-act").expires_at = utcnow() - timedelta(seconds=1)
        with pytest.raises(ServiceError) as exc:
            lab_controller.revalidate_consumed_authorization(rt, auth_id="auth-act", workflow_id="wf-1",
                                                             purpose="scenario_activation", operator_ctx=ctx)
        assert exc.value.code == "authorization_expired"
