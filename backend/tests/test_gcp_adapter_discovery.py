"""GCP adapter integration tests with SDK clients replaced by in-memory fakes."""
import base64
import json
from types import SimpleNamespace as NS
from unittest.mock import MagicMock

import pytest
from google.cloud import firestore_admin_v1, iam_admin_v1, resourcemanager_v3, run_v2, storage
from google.iam.v1 import policy_pb2

from app.adapters import gcp_discovery
from app.adapters.gcp_events import decode_pubsub_payload
from app.adapters.gcp_remediation import GcpLab
from app.schemas import ChangeOp
from lab.service_checks import classify_gcp_error, invoke_cloud_run
from test_phase7_mocked_gcp_e2e import _gcp_settings


@pytest.fixture
def discovery_clients(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    lab = GcpLab(cfg).lab
    policy = policy_pb2.Policy(version=3, etag=b"revision")
    project = NS(name=f"projects/{cfg.gcp_project_number}", project_id=cfg.gcp_project_id, parent="")
    rm = NS(get_project=lambda **kwargs: project, get_iam_policy=lambda **kwargs: policy)
    iam = NS(get_service_account=lambda **kwargs: NS(display_name="lab", unique_id="123", disabled=False),
             get_iam_policy=lambda **kwargs: policy)
    bucket_policy = NS(bindings=[], etag="etag", version=3)
    bucket = NS(project_number=cfg.gcp_project_number, location=cfg.gcp_region,
                iam_configuration=NS(uniform_bucket_level_access_enabled=True, public_access_prevention="enforced"),
                get_iam_policy=lambda **kwargs: bucket_policy)
    gcs = NS(get_bucket=lambda name: bucket, list_blobs=lambda *args, **kwargs: [NS(name="documents/example.json")])
    service = NS(template=NS(service_account=lab.sa_email("document")), uri="https://example.run.app")
    run = NS(get_service=lambda **kwargs: service, get_iam_policy=lambda **kwargs: policy)
    monkeypatch.setattr(gcp_discovery, "controller_credentials", lambda settings: (object(), None, None, None, False))
    monkeypatch.setattr(gcp_discovery, "_discover_deny_policies", lambda *args: ([], True))
    monkeypatch.setattr(gcp_discovery, "_confirm_no_standalone_pab_bindings", lambda creds, number, warnings: warnings.append("Principal Access Boundary visibility unknown") or False)
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: rm)
    monkeypatch.setattr(iam_admin_v1, "IAMClient", lambda **kwargs: iam)
    monkeypatch.setattr(storage, "Client", lambda **kwargs: gcs)
    monkeypatch.setattr(run_v2, "ServicesClient", lambda **kwargs: run)
    monkeypatch.setattr(firestore_admin_v1, "FirestoreAdminClient", lambda **kwargs: NS(get_database=lambda **kw: NS(location_id=cfg.gcp_region)))
    return cfg, lab, iam, bucket


def test_discovery_builds_normalized_gcp_topology(discovery_clients):
    cfg, lab, _, _ = discovery_clients
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert env.mode == "gcp" and env.discovery_complete and env.project_number == cfg.gcp_project_number
    assert {i.id for i in env.identities} == {"controller", "reports", "document", "analytics", "document-caller"}
    assert {r.id for r in env.resources} == {"sensitive-bucket", "report-bucket", "firestore-db", "document-service"}
    assert env.resource("document-service").runtime_service_account == "document"
    assert env.resource("sensitive-bucket").uniform_bucket_level_access
    assert env.project_iam_policy.etag == base64.b64encode(b"revision").decode()


def test_unreadable_service_account_makes_discovery_partial(discovery_clients):
    cfg, lab, iam, _ = discovery_clients
    iam.get_service_account = MagicMock(side_effect=PermissionError("denied"))
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert not env.discovery_complete and env.discovery_status == "partial"
    assert env.identity("reports").iam_policy is None
    assert env.identity("reports").discovery_status == "failed"
    assert env.identity("reports").warnings
    assert any("service account" in warning for warning in env.warnings)


def test_cross_project_bucket_is_never_accepted(discovery_clients):
    cfg, lab, _, bucket = discovery_clients
    bucket.project_number = "111111111111"
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert not env.discovery_complete and env.resource("sensitive-bucket") is None
    assert any("not configured lab project" in warning for warning in env.warnings)


def test_unreadable_deny_policy_is_not_treated_as_absent(discovery_clients, monkeypatch):
    cfg, lab, _, _ = discovery_clients
    monkeypatch.setattr(gcp_discovery, "_discover_deny_policies", lambda *args: ([], False))
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert env.discovery_complete and env.guardrail_visibility == "unavailable" and env.authorization_uncertainty()


def test_live_discovery_does_not_assume_principal_boundaries_are_absent(discovery_clients):
    from app.core.permissions import UNKNOWN, authorize
    cfg, lab, _, _ = discovery_clients
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert env.guardrail_visibility == "partial"
    assert any("Principal Access Boundary" in w for w in env.authorization_uncertainty())
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN


def test_deny_discovery_reads_all_pages_and_fails_closed_on_partial(monkeypatch):
    from google.auth.transport import requests as auth_requests
    calls = []
    class Session:
        def __init__(self, creds): pass
        def get(self, url, **kwargs):
            calls.append(kwargs.get("params"))
            if len(calls) == 1:
                return NS(status_code=200, json=lambda: {"policies": [{"name": "first"}], "nextPageToken": "next"})
            return NS(status_code=200, json=lambda: {"policies": [{"name": "second"}]})
    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    policies, complete = gcp_discovery._discover_deny_policies(None, "123", [])
    assert complete and [p.name for p in policies] == ["first", "second"]
    assert calls == [None, {"pageToken": "next"}]

    calls.clear()
    class Broken(Session):
        def get(self, url, **kwargs):
            if calls:
                return NS(status_code=403)
            return super().get(url, **kwargs)
    monkeypatch.setattr(auth_requests, "AuthorizedSession", Broken)
    warnings = []
    policies, complete = gcp_discovery._discover_deny_policies(None, "123", warnings)
    assert not complete and not policies and warnings


@pytest.mark.parametrize(("pages", "expected"), [
    ([{"policyBindings": [], "nextPageToken": "next"}, {"policyBindings": []}], True),
    ([{"policyBindings": [{"name": "binding"}]}], False),
    ([{"policyBindings": [], "nextPageToken": "repeat"}, {"policyBindings": [], "nextPageToken": "repeat"}], False),
    ([{"policyBindings": "invalid"}], False),
])
def test_standalone_pab_search_requires_complete_empty_result(monkeypatch, pages, expected):
    from google.auth.transport import requests as auth_requests
    calls = []
    class Session:
        def __init__(self, creds): pass
        def get(self, url, **kwargs):
            calls.append(dict(kwargs["params"]))
            page = pages[min(len(calls) - 1, len(pages) - 1)]
            return NS(status_code=200, json=lambda: page)
    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    warnings = []
    assert gcp_discovery._confirm_no_standalone_pab_bindings(None, "123", warnings) is expected
    assert bool(warnings) is (not expected)
    assert calls[0]["target"] == "//cloudresourcemanager.googleapis.com/projects/123"


def test_standalone_pab_search_denied_is_unknown(monkeypatch):
    from google.auth.transport import requests as auth_requests
    class Session:
        def __init__(self, creds): pass
        def get(self, url, **kwargs): return NS(status_code=403)
    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    warnings = []
    assert not gcp_discovery._confirm_no_standalone_pab_bindings(None, "123", warnings)
    assert warnings and "UNKNOWN" in warnings[0]


def test_confirmed_empty_pab_search_can_preserve_standalone_visibility(discovery_clients, monkeypatch):
    cfg, lab, _, _ = discovery_clients
    monkeypatch.setattr(gcp_discovery, "_confirm_no_standalone_pab_bindings", lambda *args: True)
    env = gcp_discovery.discover_environment(cfg, lab, verify_cloud_asset=False)
    assert env.guardrail_visibility == "standalone_no_org"
    assert not any("Principal Access Boundary" in w for w in env.warnings)


def test_dry_run_uses_no_credentials(tmp_path, monkeypatch):
    adapter = GcpLab(_gcp_settings(tmp_path))
    monkeypatch.setattr(adapter, "_creds", lambda: pytest.fail("must not use cloud credentials"))
    result = adapter.apply_changes([ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False)], dry_run=True)
    assert result[0]["status"] == "dry_run"


def test_service_account_disable_calls_iam_and_reports_failure(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    adapter = GcpLab(cfg)
    monkeypatch.setattr(adapter, "_creds", lambda: object())
    iam = MagicMock()
    iam.disable_service_account.side_effect = [None, PermissionError("denied")]
    monkeypatch.setattr(iam_admin_v1, "IAMClient", lambda **kwargs: iam)
    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", lambda **kwargs: MagicMock())
    monkeypatch.setattr(storage, "Client", lambda **kwargs: MagicMock())
    monkeypatch.setattr(run_v2, "ServicesClient", lambda **kwargs: MagicMock())
    ops = [ChangeOp(op="set_service_account_enabled", target=sa, target_type="service_account", enabled=False) for sa in ("reports", "analytics")]
    result = adapter.apply_changes(ops)
    assert [r["status"] for r in result] == ["applied", "failed"]
    assert iam.disable_service_account.call_args_list[0].kwargs["name"].endswith(adapter.lab.sa_email("reports"))


@pytest.mark.parametrize(("code", "expected"), [(401, "AUTHENTICATION_FAILED"), (403, "ACCESS_DENIED"), (404, "MISSING_RESOURCE"), (429, "THROTTLED"), (503, "APPLICATION_ERROR")])
def test_probe_error_classification(code, expected):
    error = Exception("test")
    error.code = code
    assert classify_gcp_error(error)[0] == expected


@pytest.mark.parametrize(("status", "payload", "expected"), [
    (200, {"status": "ok", "customer_id": "CUST001", "record": {"customer_id": "CUST001"}}, "ALLOWED"),
    (200, {"status": "ok", "customer_id": "CUST002", "record": {}}, "APPLICATION_ERROR"),
    (401, {}, "AUTHENTICATION_FAILED"), (403, {}, "ACCESS_DENIED"), (500, {}, "APPLICATION_ERROR"),
])
def test_cloud_run_probe_validates_status_and_response(status, payload, expected):
    session = NS(post=lambda *a, **kw: NS(status_code=status, text="error", json=lambda: payload))
    result = invoke_cloud_run(session, "https://example.run.app", "CUST001", correlation_id="correlation-1")
    assert result["outcome"] == expected and result["correlation_id"] == "correlation-1"


def test_pubsub_decodes_sdk_and_push_envelopes_once():
    entry = {"logName": "projects/lab/logs/audit", "insertId": "entry"}
    raw = json.dumps(entry).encode()
    assert decode_pubsub_payload(raw) == entry
    assert decode_pubsub_payload(json.dumps({"message": {"data": base64.b64encode(raw).decode()}}).encode()) == entry
    with pytest.raises((ValueError, UnicodeDecodeError)):
        decode_pubsub_payload(b"not-json")


def test_gcp_mode_rejects_missing_project():
    from app.config import ConfigError, Settings
    with pytest.raises(ConfigError):
        Settings(mode="gcp", gcp_project_id="").validate()
