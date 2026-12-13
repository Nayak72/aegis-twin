import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.core.safety import SafetyError, validate_account, validate_ops
from app.schemas import ChangeOp
from fakes import RecordingAwsLikeAdapter

TAG = ("aegistwin", "lab")


def _to_approval(client, scenario="unauthorized_lambda_permission"):
    iid = client.post(f"/api/scenarios/{scenario}/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
    return iid, ap


def test_wrong_account_rejected(settings):
    with pytest.raises(SafetyError):
        validate_account(RecordingAwsLikeAdapter(settings, account="999999999999"))


def test_wrong_resource_rejected(fixture_env):
    env, lab = fixture_env
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="delete_inline_policy", target="aegis-sensitive-data", policy_name="x")], env, lab, "remediation", TAG)


def test_protected_identity_rejected(fixture_env):
    env, lab = fixture_env
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="delete_inline_policy", target="lab-lambda-role", policy_name="aegistwin-lambda-data")],
                     env, lab, "remediation", TAG)


def test_arbitrary_allow_policy_rejected(fixture_env):
    env, lab = fixture_env
    op = ChangeOp(op="put_inline_policy", target="lab-reports-user", policy_name="aegistwin-containment-x",
                  document={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    with pytest.raises(SafetyError):
        validate_ops([op], env, lab, "remediation", TAG)


def test_missing_tag_rejected(fixture_env):
    env, lab = fixture_env
    env.identity("lab-reports-user").tags = {}
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="x")], env, lab, "remediation", TAG)


def test_missing_approval_rejected(client):
    iid, ap = _to_approval(client)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": "wrong"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "invalid_approval"


def test_unacknowledged_approval_rejected(client):
    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    r = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t"})
    assert r.status_code == 400


def test_execution_before_approval_impossible(client):
    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": 1, "approval_token": "x"})
    assert r.status_code in (404, 409)  # scenario-owned: rejected by the workspace (no approval) before any lookup


def test_expired_approval_rejected(client):
    from app.database import session_scope
    from app.models import ActionRow
    from app.core.lab_model import utcnow

    iid, ap = _to_approval(client)
    with session_scope() as db:
        db.get(ActionRow, ap["id"]).approval_expires_at = utcnow() - timedelta(seconds=1)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 403 and r.json()["error"]["code"] == "approval_expired"


def test_stale_simulation_rejected(client):
    from app.services.runtime import get_runtime

    iid = client.post("/api/scenarios/unauthorized_lambda_permission/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    rt = get_runtime()
    rt.adapter.apply_changes([ChangeOp(op="delete_inline_policy", target="lab-reports-user", policy_name="aegistwin-scenario-lambda-invoke")])
    r = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_simulation"


def test_environment_change_after_approval_blocks_execution(client):
    from app.services.runtime import get_runtime

    iid, ap = _to_approval(client)
    get_runtime().adapter.apply_changes([ChangeOp(op="delete_inline_policy", target="lab-reports-user",
                                                  policy_name="aegistwin-scenario-lambda-invoke")])
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 409


def test_duplicate_execution_prevented(client):
    iid, ap = _to_approval(client)
    body = {"action_id": ap["id"], "approval_token": ap["approval_token"]}
    assert client.post(f"/api/incidents/{iid}/remediate", json=body).status_code == 200
    r = client.post(f"/api/incidents/{iid}/remediate", json=body)
    assert r.status_code == 409 and r.json()["error"]["code"] == "duplicate_execution"


def test_snapshot_failure_prevents_execution(client, monkeypatch):
    from app.services import incident_service
    from app.services.runtime import get_runtime

    iid, ap = _to_approval(client)
    rev_before = get_runtime().revision()

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(incident_service, "write_snapshot", boom)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 409 and r.json()["error"]["code"] == "remediation_aborted"
    assert get_runtime().revision() == rev_before  # no change applied


def _aws_like_client(settings, adapter):
    from contextlib import contextmanager
    from app.main import create_app

    settings.mode = "aws"
    settings.operator_secret = "test-operator-secret"

    @contextmanager
    def _ctx():
        with TestClient(create_app(settings, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
            unauth = client.post("/api/incidents/1/approve", json={"strategy_id": "x", "approved_by": "t", "acknowledge": True})
            assert unauth.status_code == 401
            login = client.post("/api/auth/login", json={"operator_name": "tester", "secret": "test-operator-secret"})
            assert login.status_code == 200
            client.headers["X-AegisTwin-CSRF"] = login.json()["csrf_token"]
            yield client

    return _ctx()


def test_dry_run_makes_no_mutating_calls(settings):
    settings.dry_run = True
    adapter = RecordingAwsLikeAdapter(settings)
    adapter.apply_changes([ChangeOp(**adapter.lab.render(o)) for o in json.loads(
        (settings.fixture_dir / "scenario_1.json").read_text())["setup_operations"]], dry_run=False)
    adapter.mutations.clear()
    from app.services.scenario_service import replay

    with _aws_like_client(settings, adapter) as client:
        from app.services.runtime import get_runtime

        iid = replay(get_runtime(), "scenario_1")["incidents_created"][0]
        client.post(f"/api/incidents/{iid}/analyze")
        rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
        ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
        ex = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]}).json()
        assert ex["status"] == "DRY_RUN" and ex["mode"] == "dry-run"
        assert adapter.mutations == []
        assert client.post(f"/api/incidents/{iid}/verify", json={}).status_code == 409  # NOT_APPLICABLE
        # scenario run in AWS mode requires approval token
        assert client.post("/api/scenarios/excessive_s3_access/run", json={}).status_code == 400


def test_partial_completion_reported(settings):
    settings.dry_run = False
    adapter = RecordingAwsLikeAdapter(settings, fail_after=1)
    sc = json.loads((settings.fixture_dir / "scenario_2.json").read_text())
    FixtureApply = super(RecordingAwsLikeAdapter, adapter).apply_changes
    FixtureApply([ChangeOp(**adapter.lab.render(o)) for o in sc["setup_operations"]])
    from app.services.scenario_service import replay

    with _aws_like_client(settings, adapter) as client:
        from app.services.runtime import get_runtime

        iid = replay(get_runtime(), "scenario_2")["incidents_created"][0]
        client.post(f"/api/incidents/{iid}/analyze")
        rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
        assert rec.startswith("COMBINED")
        ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
        ex = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]}).json()
        assert ex["status"] == "PARTIAL" and len(ex["completed_changes"]) == 1
        assert client.get(f"/api/incidents/{iid}").json()["status"] == "FAILED"


def test_wrong_account_blocks_live_remediation(settings):
    settings.dry_run = False
    adapter = RecordingAwsLikeAdapter(settings, account="999999999999")
    sc = json.loads((settings.fixture_dir / "scenario_1.json").read_text())
    super(RecordingAwsLikeAdapter, adapter).apply_changes([ChangeOp(**adapter.lab.render(o)) for o in sc["setup_operations"]])
    from app.services.scenario_service import replay

    with _aws_like_client(settings, adapter) as client:
        from app.services.runtime import get_runtime

        iid = replay(get_runtime(), "scenario_1")["incidents_created"][0]
        client.post(f"/api/incidents/{iid}/analyze")
        rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
        ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
        r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
        assert r.status_code == 409 and adapter.mutations == []
