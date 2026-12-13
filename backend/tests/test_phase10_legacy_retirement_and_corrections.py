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

SID = "excessive_s3_access"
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


# ------------------------------------------------------------------ Organizations: ListRoots PolicyTypes tri-state
def test_list_roots_policy_type_status_is_tri_state():
    from app.adapters.aws_discovery import policy_type_status

    enabled = [{"Id": "r-1", "PolicyTypes": [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}]}]
    assert policy_type_status(enabled, "SERVICE_CONTROL_POLICY") is True
    assert policy_type_status(enabled, "RESOURCE_CONTROL_POLICY") is False  # absent on the root = confirmed disabled
    pending = [{"Id": "r-1", "PolicyTypes": [{"Type": "RESOURCE_CONTROL_POLICY", "Status": "PENDING_ENABLE"}]}]
    assert policy_type_status(pending, "RESOURCE_CONTROL_POLICY") is None
    assert policy_type_status([], "SERVICE_CONTROL_POLICY") is None  # nothing readable = unknown


class _FakeOrg:
    def __init__(self, *, org_id="o-lab", rcp_status=None, account_in_org=True):
        self.org_id, self.rcp_status, self.account_in_org = org_id, rcp_status, account_in_org

    def describe_organization(self):
        return {"Organization": {"Id": self.org_id, "MasterAccountId": "999988887777"}}

    def describe_account(self, AccountId):
        if not self.account_in_org:
            from botocore.exceptions import ClientError
            raise ClientError({"Error": {"Code": "AccountNotFoundException"}}, "DescribeAccount")
        return {"Account": {"Id": AccountId, "Status": "ACTIVE"}}

    def list_roots(self):
        types = [{"Type": "SERVICE_CONTROL_POLICY", "Status": "ENABLED"}]
        if self.rcp_status:
            types.append({"Type": "RESOURCE_CONTROL_POLICY", "Status": self.rcp_status})
        return {"Roots": [{"Id": "r-root", "PolicyTypes": types}]}

    def list_parents(self, ChildId):
        return {"Parents": [{"Id": "r-root", "Type": "ROOT"}]}

    def get_paginator(self, name):
        method = getattr(self, name)

        class _P:
            def paginate(self, **kw):
                return [method(**kw)]
        return _P()

    def list_policies_for_target(self, TargetId, Filter, **_):
        return {"Policies": [{"Id": f"p-{TargetId}", "Name": "FullAWSAccess", "Arn": "arn:x"}]} if Filter == "SERVICE_CONTROL_POLICY" else {"Policies": []}

    def describe_policy(self, PolicyId):
        return {"Policy": {"Content": json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})}}


def _discovery(fake, expected_org_id=None):
    from app.adapters.aws_discovery import AwsDiscovery
    from app.core.lab_model import fixture_lab_map
    from app.config import Settings

    lab = fixture_lab_map(Settings().fixture_dir)
    d = AwsDiscovery(object(), lab, {}, org_session=object(), expected_org_id=expected_org_id)
    d._client = lambda name, sess=None: fake
    return d


def test_confirmed_disabled_rcp_does_not_block_and_delegated_read_profile_is_accepted():
    # The read profile lives in the management account (999988887777), NOT the lab account: still valid.
    out = _discovery(_FakeOrg(rcp_status=None))._organizational_guardrails()
    assert out["rcp_enabled"] is False and out["scp_enabled"] is True
    assert out["visibility"] == "complete", out["advisory"]


def test_pending_policy_type_keeps_guardrails_uncertain():
    out = _discovery(_FakeOrg(rcp_status="PENDING_ENABLE"))._organizational_guardrails()
    assert out["rcp_enabled"] is None and out["visibility"] == "observed_only"


def test_read_profile_from_another_organization_is_rejected():
    out = _discovery(_FakeOrg(org_id="o-other"), expected_org_id="o-lab")._organizational_guardrails()
    assert out["visibility"] == "unavailable" and "not the authorized organization" in out["advisory"]
    out = _discovery(_FakeOrg(account_in_org=False))._organizational_guardrails()
    assert out["visibility"] == "unavailable"


# ------------------------------------------------------------------ consumed-authorization revalidation
def test_revalidate_consumed_authorization_fails_closed(tmp_path):
    from datetime import timedelta

    from app.config import Settings
    from app.core.lab_model import utcnow
    from app.models import OperatorSessionRow, WorkflowAuthorizationRow
    from app.services import auth_service, lab_controller
    from app.services.runtime import get_runtime
    from test_phase3_controller_and_auth import _aws_settings, _DummyAwsAdapter

    cfg = _aws_settings(tmp_path, operator_secret="op-pass")
    with TestClient(create_app(cfg, adapter=_DummyAwsAdapter(cfg)), headers={"X-AegisTwin-Client": "tests"}):
        rt = get_runtime()
        from app.models import ScenarioWorkflowRow
        with session_scope() as db:
            db.add(ScenarioWorkflowRow(id="wf-1", environment_id=cfg.environment_id, idempotency_key="k-wf-1",
                                       scenario_id=SID, mode="aws", status="RUNNING", stage="ACTIVATING_SCENARIO"))
            db.flush()
            db.add(OperatorSessionRow(id="s-ok", token_hash="a" * 64, csrf_token_hash="c" * 64, operator_name="alice",
                                      auth_method="shared_operator_secret", expires_at=utcnow() + timedelta(hours=1)))
            db.add(WorkflowAuthorizationRow(
                id="auth-act", environment_id=cfg.environment_id, workflow_id="wf-1", purpose="scenario_activation",
                account_id=cfg.allowed_account_id, region=cfg.aws_region, operator_name="alice", aws_principal_arn="",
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
