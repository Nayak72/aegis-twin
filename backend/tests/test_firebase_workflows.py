"""Exercise the Firebase workflow offline with an in-memory HTTP double.

No ADC, sockets or live resources. Set AEGIS_TEST_LATENCY_MS to model the
round trip for each remote API call. Timings cover preview through report.
"""
import json
import os
import threading
import time
from collections import Counter
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
import requests
from fastapi.testclient import TestClient

from backend.app.adapters import firebase_auth as auth
from backend.app.adapters.firebase_discovery import decode_firestore_doc, encode_firestore_value
from backend.app.config import REPO_ROOT, Settings
from backend.app.core.lab_model import approved_identities_baseline, firebase_lab_map, sample_data
from backend.app.core.scenario_registry import CANONICAL_IDS
from backend.app.main import create_app
from backend.app.services import lab_controller, scenario_executor
from lab.document_service import main as document_service


def response(data, code=200):
    return SimpleNamespace(status_code=code, json=lambda: data, text=json.dumps(data))


class LocalCloud:
    """Only the synthetic records and REST operations used by the four test cases."""
    def __init__(self, settings):
        self.settings = settings
        self.calls = Counter()
        self.lock = threading.Lock()
        self.delay = float(os.getenv("AEGIS_TEST_LATENCY_MS", "0")) / 1000
        self.tokens = {}
        self.root = f"projects/{settings.project_id}/databases/(default)/documents/"
        self.accounts = {}
        self.docs = {}
        lab = firebase_lab_map(settings)
        for key, state in approved_identities_baseline(lab).items():
            self.accounts[key] = dict(email=lab.identity_email(key), localId=key,
                                      customAttributes=json.dumps(state["custom_claims"]), emailVerified=True)
            self.put("lab_users/" + key, {"logical_id": key})
            self.put("session_controls/" + key, {"disabled": False, "min_auth_time": 0, "block_elevated_claims": False})
            self.put("lab_entitlements/" + key, {
                "logical_id": key, "disabled": False, "allowed_collections": state["allowed_collections"],
                "document_service_invoke": state["document_service_invoke"],
            })
        self.put("lab_configuration/document_service_policy", {"revoked_before_by_uid": {}})
        data = sample_data()
        for c in data["customers"]:
            self.put("customer_records/" + c["customer_id"], c)
        for coll in ("sensitive_documents", "reporting_assets"):
            for key, value in data[coll].items():
                self.put(coll + "/" + key, value)

    def put(self, path, fields):
        self.docs[path] = dict(name=self.root + path, updateTime="v1",
                               fields={k: encode_firestore_value(v) for k, v in fields.items()})

    def request(self, session, method, url, **kwargs):
        path = urlsplit(url).path
        body = kwargs.get("json", {})
        headers = kwargs.get("headers", {})
        if url.startswith(self.settings.local_document_service_url):
            return self.client.request(method, path, json=body, headers=headers)
        if self.delay:
            time.sleep(self.delay)
        with self.lock:
            self.calls[path] += 1
        if path.endswith("accounts:signInWithPassword"):
            user = next(u for u in self.accounts.values() if u["email"] == body["email"])
            if user.get("disabled"):
                return response({"error": {"message": "USER_DISABLED"}}, 400)
            key = user["localId"]
            token = f"test-{time.monotonic_ns()}"
            self.tokens[token] = dict(json.loads(user["customAttributes"]), sub=key, email=user["email"],
                                      email_verified=True, auth_time=int(time.time()))
            return response(dict(idToken=token, localId=key, email=user["email"]))
        if not hasattr(session, "credentials"):
            assert method.upper() == "GET" and "/documents/" in path
            key = path.split("/documents/")[1]
            claims = self.tokens[headers["Authorization"].removeprefix("Bearer ")]
            uid = claims["sub"]
            ent = decode_firestore_doc(self.docs["lab_entitlements/" + uid])
            ctrl = decode_firestore_doc(self.docs["session_controls/" + uid])
            collection = key.split("/")[0]
            allowed = collection in ent["allowed_collections"]
            if claims.get("elevated_role") == "analytics" and not ctrl["block_elevated_claims"]:
                allowed |= collection == "customer_records"
            if not allowed or ent["disabled"] or claims["auth_time"] < ctrl["min_auth_time"]:
                return response({"error": {"message": "Missing or insufficient permissions.", "status": "PERMISSION_DENIED"}}, 403)
            return response(self.docs[key])
        if path.endswith("/accounts:lookup"):
            return response({"users": list(self.accounts.values())})
        if path.endswith("/accounts:update"):
            user = self.accounts[body["localId"]]
            user.update(body)
            if "disableUser" in body:
                user["disabled"] = body["disableUser"]
            return response(user)
        if path.endswith("/documents:batchGet"):
            return response([{"found": self.docs[name.removeprefix(self.root)]} for name in reversed(body["documents"])])
        if "/documents/" in path:
            key = path.split("/documents/")[1]
            if "/" not in key:
                return response({"documents": [v for k, v in self.docs.items() if k.startswith(key + "/")]})
            doc = self.docs[key]
            if method.upper() == "PATCH":
                assert dict(kwargs["params"])["currentDocument.updateTime"] == doc["updateTime"]
                doc["fields"].update(body["fields"])
                doc["updateTime"] += "a"
            return response(doc)
        if path.endswith("/releases/cloud.firestore"):
            return response({"rulesetName": f"projects/{self.settings.project_id}/rulesets/testing"})
        if path.endswith("/rulesets/testing"):
            return response({"source": {"files": [{"content": (REPO_ROOT / "firestore.rules").read_text(encoding="utf-8")}]}})
        if path.endswith("/billingInfo"):
            return response({"billingEnabled": False})
        if path.endswith("/databases/(default)"):
            return response({"locationId": "us-central1", "databaseEdition": "STANDARD", "freeTier": True})
        if path.endswith("/webApps"):
            return response({"apps": [{"name": "projects/offline-lab/webApps/test"}]})
        if path.endswith("/config"):
            return response({"apiKey": self.settings.firebase_web_api_key})
        if path.endswith("/" + self.settings.project_id):
            return response({"projectNumber": self.settings.firebase_project_number})
        raise AssertionError(path)


@pytest.fixture
def offline_lab(monkeypatch, tmp_path):
    cfg = Settings(mode="firebase", firebase_project_id="offline-lab", firebase_project_number="12345",
                   firebase_web_api_key="offline-test-key", operator_secret="local-test-user",
                   synthetic_user_password="synthetic-only", dry_run=False, legacy_incident_workflow=False,
                   database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}", runtime_dir=tmp_path / "runtime",
                   snapshot_dir=tmp_path / "snapshots", report_dir=tmp_path / "reports",
                   live_evidence_timeout_seconds=5, live_evidence_poll_seconds=1)
    cloud = LocalCloud(cfg)
    # Keep test-only operators and Firebase user identities isolated from other tests.

    def fake_admin(credentials):
        session = requests.Session()
        session.credentials = credentials
        return session

    monkeypatch.setattr(auth, "_THREAD_SESSIONS", threading.local())
    monkeypatch.setattr(auth, "_VERIFIED_PROJECT_BINDINGS", {})
    monkeypatch.setattr(auth, "_RETAINED_TOKENS", {})
    monkeypatch.setattr(auth, "AuthorizedSession", fake_admin)
    monkeypatch.setattr(auth, "admin_credentials", lambda _: SimpleNamespace(service_account_email="lab@example.invalid"))
    monkeypatch.setattr(auth, "_decode_jwt_unverified_payload", lambda tok: cloud.tokens[tok])
    monkeypatch.setattr(auth.google_id_token, "verify_firebase_token", lambda tok, *a, **kw: cloud.tokens[tok])
    monkeypatch.setattr(requests.Session, "request", lambda session, *a, **kw: cloud.request(session, *a, **kw))
    # Explicitly run the baseline check after the in-process HTTP client is ready.
    monkeypatch.setattr(lab_controller, "ensure_startup_baseline_verified", lambda rt: None)
    monkeypatch.setattr(document_service, "_RUNTIME_TOKEN_CACHE", {})
    with TestClient(create_app(cfg), headers={"X-AegisTwin-Client": "test", "Origin": cfg.frontend_url}) as client:
        cloud.client = client
        def post(path, **body):
            result = client.post("/api/" + path, json=body)
            assert result.is_success, result.text
            return result.json()

        login = post("auth/login", operator_name="tester", secret=cfg.operator_secret)
        client.headers["X-AegisTwin-CSRF"] = login["csrf_token"]
        post("lab/baseline/reverify")
        yield client, cloud, post


@pytest.mark.parametrize("scenario", CANONICAL_IDS)
def test_offline_firebase_workflow(offline_lab, scenario):
    client, cloud, post = offline_lab
    prefix = f"scenarios/{scenario}/workflow/"
    cloud.calls.clear()
    t0 = time.monotonic()
    plan = post(prefix + "preview")
    assert plan["eligible"], plan["blockers"]
    wf = post(prefix + "start", idempotency_key="offline-" + scenario, preview_id=plan["preview_id"],
              approved_by="tester", acknowledge=True, **plan["default_containment_envelope"])
    while time.monotonic() - t0 < 90:
        wf = scenario_executor.get(wf["workflow_id"])
        if wf["status"] in scenario_executor.TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}:
            break
        time.sleep(0.025)
    print(scenario, round(time.monotonic() - t0, 3), "seconds", sum(cloud.calls.values()), "mock calls",
          wf["stage"], wf.get("error_message"), wf.get("availability_status"))
    assert wf["status"] == "COMPLETED", wf.get("error_message")
    assert wf["security_status"] == "PASS"
    assert wf["availability_status"] == ("DISRUPTED" if scenario == CANONICAL_IDS[-1] else "PASS")
    assert wf["report_status"] == "READY"
    assert client.get("/api/workflows/" + wf["workflow_id"] + "/report").is_success


def test_approval_pause_refetches_before_any_mutation(offline_lab):
    _, cloud, post = offline_lab
    sc = CANONICAL_IDS[0]
    wf = post(f"scenarios/{sc}/workflow/start", idempotency_key="wait-for-approval")
    key = wf["workflow_id"]
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wf = scenario_executor.get(key)
        if wf["status"] == "WAITING_FOR_AUTHORIZATION":
            break
        time.sleep(0.025)
    assert wf["stage"] == "WAITING_FOR_ACTIVATION_AUTHORIZATION"
    assert cloud.docs["lab_entitlements/reports"]["updateTime"] == "v1"
    # External drift while paused must invalidate the preview.
    cloud.put("reporting_assets/extra.csv", {"title": "fixture-only change"})
    reads = sum(v for k, v in cloud.calls.items() if k.endswith("/documents/reporting_assets"))
    post(f"workflows/{key}/authorize", purpose="scenario_activation", approved_by="tester", acknowledge=True)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        wf = scenario_executor.get(key)
        if wf["status"] in scenario_executor.TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}:
            break
        time.sleep(0.025)
    assert sum(v for k, v in cloud.calls.items() if k.endswith("/documents/reporting_assets")) > reads
    assert cloud.docs["lab_entitlements/reports"]["updateTime"] == "v1"
    assert wf["status"] in {"BLOCKED", "WAITING_FOR_AUTHORIZATION"}
    if wf["status"] == "WAITING_FOR_AUTHORIZATION":
        post(f"workflows/{key}/cancel", reason="end of offline check")


def test_reset_after_abnormal_data_collection_reenables_session_controls(offline_lab):
    _, cloud, post = offline_lab
    scenario = CANONICAL_IDS[-1]
    plan = post(f"scenarios/{scenario}/workflow/preview")
    wf = post(
        f"scenarios/{scenario}/workflow/start",
        idempotency_key="reset-after-" + scenario,
        preview_id=plan["preview_id"],
        approved_by="tester",
        acknowledge=True,
        **plan["default_containment_envelope"],
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        wf = scenario_executor.get(wf["workflow_id"])
        if wf["status"] in scenario_executor.TERMINAL_WORKFLOW_STATUSES:
            break
        time.sleep(0.025)
    assert wf["status"] == "COMPLETED", wf.get("error_message")
    assert decode_firestore_doc(cloud.docs["session_controls/document-caller"])["disabled"] is True

    preview = post("lab/reset/preview", reenable_service_accounts=True)
    reset = post(
        "lab/reset",
        idempotency_key="reset-doc-caller-check",
        operation_token=preview["operation_token"],
        approved_by="tester",
        acknowledge=True,
        reenable_service_accounts=True,
    )
    assert reset["status"] == "SUCCEEDED", reset.get("warnings")
    assert reset["baseline_verified"] is True
    assert decode_firestore_doc(cloud.docs["session_controls/document-caller"])["disabled"] is False
    assert decode_firestore_doc(cloud.docs["lab_entitlements/document-caller"])["disabled"] is False

