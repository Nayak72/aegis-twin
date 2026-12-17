"""GCP IAM adapter tests using in-memory service clients."""
from unittest.mock import MagicMock

import pytest
from google.cloud import iam_admin_v1, resourcemanager_v3, run_v2, storage
from google.iam.v1 import policy_pb2

from app.adapters.gcp_remediation import GcpLab, _encode_etag
from app.schemas import ChangeOp
from test_phase7_mocked_gcp_e2e import _gcp_settings


def test_service_account_binding_checks_etag_and_preserves_other_members(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    adapter = GcpLab(cfg)
    monkeypatch.setattr(adapter, "_creds", lambda: object())
    existing = "serviceAccount:other@example.iam.gserviceaccount.com"
    member = adapter.lab.member("reports")
    role = "roles/iam.serviceAccountTokenCreator"
    policy = policy_pb2.Policy(etag=b"current", bindings=[policy_pb2.Binding(role=role, members=[existing])])
    iam = MagicMock()
    iam.get_iam_policy.return_value = policy
    monkeypatch.setattr(iam_admin_v1, "IAMClient", lambda **kwargs: iam)
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: MagicMock())
    monkeypatch.setattr(storage, "Client", lambda **kwargs: MagicMock())
    monkeypatch.setattr(run_v2, "ServicesClient", lambda **kwargs: MagicMock())

    op = ChangeOp(op="add_iam_binding_member", target="analytics", target_type="service_account",
                  role=role, member=member, expected_etag=_encode_etag(b"stale"))
    conflict = adapter.apply_changes([op])
    assert conflict[0]["status"] == "conflict"
    iam.set_iam_policy.assert_not_called()

    op.expected_etag = _encode_etag(b"current")
    result = adapter.apply_changes([op])
    assert result[0]["status"] == "applied"
    assert result[0]["role"] == role and result[0]["member"] == member
    request = iam.set_iam_policy.call_args.kwargs["request"]
    assert request.policy.etag == b"current"
    assert set(request.policy.bindings[0].members) == {existing, member}


def test_dry_run_does_not_construct_cloud_clients(tmp_path, monkeypatch):
    adapter = GcpLab(_gcp_settings(tmp_path))
    monkeypatch.setattr(adapter, "_creds", lambda: (_ for _ in ()).throw(AssertionError("credential lookup")))
    op = ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False)
    assert adapter.apply_changes([op], dry_run=True)[0]["status"] == "dry_run"


@pytest.mark.parametrize("external_change", [False, True])
def test_repeated_policy_writes_follow_own_etag_and_stop_on_external_drift(tmp_path, monkeypatch, external_change):
    cfg = _gcp_settings(tmp_path)
    adapter = GcpLab(cfg)
    monkeypatch.setattr(adapter, "_creds", lambda: object())
    role = "roles/iam.serviceAccountTokenCreator"
    iam = MagicMock()
    first = policy_pb2.Policy(etag=b"before")
    second = policy_pb2.Policy(etag=b"external" if external_change else b"after")
    iam.get_iam_policy.side_effect = [first, second]
    iam.set_iam_policy.return_value = policy_pb2.Policy(etag=b"after")
    monkeypatch.setattr(iam_admin_v1, "IAMClient", lambda **kwargs: iam)
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: MagicMock())
    monkeypatch.setattr(storage, "Client", lambda **kwargs: MagicMock())
    monkeypatch.setattr(run_v2, "ServicesClient", lambda **kwargs: MagicMock())
    ops = [ChangeOp(op="add_iam_binding_member", target="analytics", target_type="service_account",
                    role=role, member=adapter.lab.member(member), expected_etag=_encode_etag(b"before"))
           for member in ("reports", "document-caller")]
    ops.append(ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False))
    result = adapter.apply_changes(ops)
    if external_change:
        assert [r["status"] for r in result] == ["applied", "conflict"]
        assert iam.set_iam_policy.call_count == 1
        iam.disable_service_account.assert_not_called()
    else:
        assert [r["status"] for r in result] == ["applied", "applied", "applied"]
        assert iam.set_iam_policy.call_count == 2


def test_operator_validation_rejects_a_mismatched_project_id(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from app.adapters import gcp_auth

    cfg = _gcp_settings(tmp_path)
    creds = SimpleNamespace(service_account_email=cfg.controller_service_account)
    monkeypatch.setattr(gcp_auth, "controller_credentials", lambda settings: (creds, None, None, None, False))
    project = SimpleNamespace(project_id="different-project", name=f"projects/{cfg.gcp_project_number}",
                              state=SimpleNamespace(name="ACTIVE"))
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: SimpleNamespace(get_project=lambda **kwargs: project))
    result = gcp_auth.validate_operator(cfg, GcpLab(cfg).lab)
    assert result["status"] == "FAIL" and result["project_id"] == "different-project"


@pytest.mark.parametrize(("number", "state"), [("wrong-number", "ACTIVE"), ("999888777666", "DELETE_REQUESTED")])
def test_operator_validation_rejects_wrong_project_number_or_inactive_project(tmp_path, monkeypatch, number, state):
    from types import SimpleNamespace
    from app.adapters import gcp_auth

    cfg = _gcp_settings(tmp_path)
    creds = SimpleNamespace(service_account_email=cfg.controller_service_account)
    monkeypatch.setattr(gcp_auth, "controller_credentials", lambda settings: (creds, None, None, None, False))
    project = SimpleNamespace(project_id=cfg.gcp_project_id, name=f"projects/{number}", state=SimpleNamespace(name=state))
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: SimpleNamespace(get_project=lambda **kwargs: project))
    assert gcp_auth.validate_operator(cfg, GcpLab(cfg).lab)["status"] == "FAIL"


def test_operator_event_identity_requires_the_configured_project(tmp_path):
    cfg = _gcp_settings(tmp_path)
    lab = GcpLab(cfg).lab
    assert lab.is_operator(cfg.controller_service_account, project_id=cfg.gcp_project_id)
    assert not lab.is_operator(cfg.controller_service_account, project_id="another-project")
    assert not lab.is_operator("other@example.com", project_id=cfg.gcp_project_id)


def test_disabled_controlled_account_does_not_mint_a_test_token(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from google.cloud import iam_credentials_v1
    from app.adapters import gcp_auth

    cfg = _gcp_settings(tmp_path)
    monkeypatch.setattr(gcp_auth, "controller_credentials", lambda settings: (object(), None, None, None, False))
    iam = SimpleNamespace(get_service_account=lambda **kwargs: SimpleNamespace(disabled=True))
    tokens = MagicMock()
    monkeypatch.setattr(iam_admin_v1, "IAMClient", lambda **kwargs: iam)
    monkeypatch.setattr(iam_credentials_v1, "IAMCredentialsClient", lambda **kwargs: tokens)
    result = gcp_auth.check_test_identity_binding(cfg, GcpLab(cfg).lab, "reports")
    assert result["status"] == "FAIL"
    tokens.generate_access_token.assert_not_called()
