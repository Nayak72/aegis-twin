"""The preflight reports the usable workspace CLI without requiring cloud credentials."""
from types import SimpleNamespace

from scripts import gcp_preflight


def test_preflight_discovers_workspace_cli(tmp_path, monkeypatch):
    name = "gcloud.cmd" if gcp_preflight.os.name == "nt" else "gcloud"
    binary = tmp_path / ".tools" / "google-cloud-sdk" / "bin" / name
    binary.parent.mkdir(parents=True)
    binary.write_text("placeholder")
    monkeypatch.setattr(gcp_preflight, "ROOT", tmp_path)
    monkeypatch.setattr(gcp_preflight.shutil, "which", lambda command: None)
    seen = []
    def run(args, **kwargs):
        seen.append(args)
        return SimpleNamespace(returncode=0, stdout='{"Google Cloud SDK": "test-version"}')
    monkeypatch.setattr(gcp_preflight.subprocess, "run", run)
    result = gcp_preflight._check_gcloud()
    assert result["status"] == "PASS" and "test-version" in result["detail"]
    assert seen[0][0] == str(binary)


def test_preflight_does_not_report_broken_cli_as_available(tmp_path, monkeypatch):
    monkeypatch.setattr(gcp_preflight, "ROOT", tmp_path)
    monkeypatch.setattr(gcp_preflight.shutil, "which", lambda command: "gcloud")
    monkeypatch.setattr(gcp_preflight.subprocess, "run", lambda *args, **kwargs: SimpleNamespace(returncode=1, stdout=""))
    assert gcp_preflight._check_gcloud()["status"] == "FAIL"


def test_billing_status_is_verified_and_unreadable_is_unknown():
    class Session:
        def __init__(self, response): self.response = response
        def get(self, *args, **kwargs): return self.response

    enabled = SimpleNamespace(status_code=200, json=lambda: {"billingEnabled": True})
    disabled = SimpleNamespace(status_code=200, json=lambda: {"billingEnabled": False})
    unreadable = SimpleNamespace(status_code=403)
    assert gcp_preflight._check_billing(Session(enabled), "lab")["status"] == "PASS"
    assert gcp_preflight._check_billing(Session(disabled), "lab")["status"] == "FAIL"
    assert gcp_preflight._check_billing(Session(unreadable), "lab")["status"] == "UNKNOWN"


def test_api_check_paginates_before_declaring_a_service_missing(monkeypatch):
    monkeypatch.setattr(gcp_preflight, "REQUIRED_APIS", ["a.googleapis.com", "b.googleapis.com"])
    calls = []
    class Session:
        def get(self, url, *, params, timeout):
            calls.append(dict(params))
            if "pageToken" not in params:
                body = {"services": [{"config": {"name": "a.googleapis.com"}}], "nextPageToken": "next"}
            else:
                body = {"services": [{"name": "projects/1/services/b.googleapis.com"}]}
            return SimpleNamespace(status_code=200, json=lambda: body)
    assert gcp_preflight._check_required_apis(Session(), "lab")["status"] == "PASS"
    assert calls[1]["pageToken"] == "next"


def test_api_check_does_not_assume_unreadable_services_are_disabled(monkeypatch):
    monkeypatch.setattr(gcp_preflight, "REQUIRED_APIS", ["required.googleapis.com"])
    session = SimpleNamespace(get=lambda *args, **kwargs: SimpleNamespace(status_code=403))
    assert gcp_preflight._check_required_apis(session, "lab")["status"] == "UNKNOWN"
