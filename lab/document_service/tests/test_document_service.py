"""Offline unit tests for the Cloud Run Document Service (using dependency injection)."""
from __future__ import annotations

import json
import logging

from fastapi.testclient import TestClient

from lab.document_service.main import create_app


class _FakeStore:
    def __init__(self, customers=None, docs=None, fs_error=None, gcs_error=None):
        self.customers = customers if customers is not None else {
            "CUST001": {"customer_id": "CUST001", "name": "Sample Customer 01", "document": "customer001.json"},
            "CUST002": {"customer_id": "CUST002", "name": "Sample Customer 02", "document": "missing.json"},
            "CUSTBAD": "not-a-dict",
        }
        self.docs = docs if docs is not None else {
            "documents/customer001.json": {"customer_id": "CUST001", "classification": "CONFIDENTIAL-SYNTHETIC"},
        }
        self.fs_error = fs_error
        self.gcs_error = gcs_error

    def get_customer(self, customer_id: str):
        if self.fs_error:
            raise self.fs_error
        return self.customers.get(customer_id)

    def get_document(self, key: str):
        if self.gcs_error:
            raise self.gcs_error
        return self.docs.get(key)


def test_legitimate_invocation_and_sanitized_log(caplog):
    app = create_app(backend=_FakeStore())
    client = TestClient(app)
    with caplog.at_level(logging.INFO, logger="aegistwin.document_service"):
        r = client.post(
            "/process",
            json={"customer_id": "CUST001", "correlation_id": "corr-abc"},
            headers={"Authorization": "Bearer secret-raw-token", "X-Spoofed-Email": "attacker@evil.example"},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["correlation_id"] == "corr-abc"
    assert body["record"]["customer_id"] == "CUST001"
    assert body["document"]["classification"] == "CONFIDENTIAL-SYNTHETIC"
    joined = "\n".join(caplog.messages)
    assert "secret-raw-token" not in joined
    assert "attacker@evil.example" not in joined
    parsed = json.loads(caplog.messages[-1])
    assert parsed["authenticated_principal"] is None
    assert parsed["correlation_id"] == "corr-abc"


def test_invalid_input_returns_400():
    client = TestClient(create_app(backend=_FakeStore()))
    r = client.post("/process", json={"customer_id": "../../etc/passwd"})
    assert r.status_code == 400


def test_missing_record_returns_404():
    client = TestClient(create_app(backend=_FakeStore()))
    r = client.post("/process", json={"customer_id": "CUST999"})
    assert r.status_code == 404


def test_missing_gcs_document_returns_404():
    client = TestClient(create_app(backend=_FakeStore()))
    r = client.post("/process", json={"customer_id": "CUST002"})
    assert r.status_code == 404


def test_permission_failure_returns_403():
    client = TestClient(create_app(backend=_FakeStore(fs_error=PermissionError("missing datastore.entities.get"))))
    r = client.post("/process", json={"customer_id": "CUST001"})
    assert r.status_code == 403


def test_downstream_gcs_failure_returns_502():
    client = TestClient(create_app(backend=_FakeStore(gcs_error=RuntimeError("gcs outage"))))
    r = client.post("/process", json={"customer_id": "CUST001"})
    assert r.status_code == 502


def test_malformed_record_returns_404():
    client = TestClient(create_app(backend=_FakeStore()))
    r = client.post("/process", json={"customer_id": "CUST003"})
    assert r.status_code == 404


def test_oidc_required_rejects_unverified_caller():
    client = TestClient(create_app(backend=_FakeStore(), expected_audience="https://doc.run.app", require_verified_caller=True))
    r = client.post("/process", json={"customer_id": "CUST001"}, headers={"Authorization": "Bearer fake-token"})
    assert r.status_code == 401
