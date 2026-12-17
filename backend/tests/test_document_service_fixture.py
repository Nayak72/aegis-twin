"""Tests exercising FixtureLab's in-process Cloud Run document service & probe semantics."""
from __future__ import annotations

import json

from app.adapters.fixture import FixtureLab


def test_fixture_cloud_run_invoke_validates_caller_and_runtime_sa(settings):
    lab = FixtureLab(settings)

    # Legitimate caller (document-caller) succeeds via document runtime SA
    ok = lab.probe({"kind": "cloud_run_invoke", "principal": "document-caller", "customer_id": "CUST001"})
    assert ok.outcome == "ALLOWED"
    assert "CUST001" in json.dumps(ok.response)

    # Reports identity has no run.routes.invoke binding at baseline
    denied = lab.probe({"kind": "cloud_run_invoke", "principal": "reports", "customer_id": "CUST001"})
    assert denied.outcome == "ACCESS_DENIED"


def test_fixture_cloud_run_invoke_missing_customer_returns_app_error(settings):
    lab = FixtureLab(settings)
    res = lab.probe({"kind": "cloud_run_invoke", "principal": "document-caller", "customer_id": "CUST999"})
    assert res.outcome in ("APPLICATION_ERROR", "MISSING_RESOURCE", "UNKNOWN")
