"""Offline checks of concurrency, retry, quota and authorization invariants."""
import threading
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from backend.app.adapters import firebase_auth, firebase_remediation
from backend.app.adapters.firebase_discovery import encode_firestore_value
from backend.app.adapters.fixture import ProbeResult
from backend.app.config import Settings
from backend.app.core import verification
from backend.app.core.parallel import independent_checks, independent_reads
from lab.document_service import main as service


def test_independent_reads_overlap_and_return_in_order():
    ready = threading.Barrier(5, timeout=5)

    def fetch(i):
        ready.wait()
        return i

    assert independent_reads([lambda i=i: fetch(i) for i in range(5)]) == list(range(5))


def test_error_joins_inflight_checks():
    finished = threading.Event()
    entered = threading.Barrier(2, timeout=5)

    def fail():
        entered.wait()
        raise RuntimeError("unavailable")

    def sibling():
        entered.wait()
        finished.set()

    with pytest.raises(RuntimeError, match="unavailable"):
        independent_checks([fail, sibling])
    assert finished.is_set()


def test_user_transport_does_not_carry_identity_between_calls():
    session = firebase_auth.user_http_session()
    session.cookies.set("test", "previous")
    assert firebase_auth.user_http_session() is session
    assert not session.cookies and "Authorization" not in session.headers
    assert independent_reads([firebase_auth.user_http_session])[0] is not session


def test_parallel_recovery_uses_only_authorized_reserve(tmp_path):
    adapter = firebase_remediation.FirebaseLab(Settings(
        mode="firebase", runtime_dir=tmp_path, max_firestore_ops_per_day=105,
    ))
    assert adapter.record_cloud_ops("discovery", 5)[0]

    def check():
        return adapter.record_cloud_ops("reset", estimated_ops=2)[0]

    assert independent_checks([check, check]) == [False, False]
    with adapter.recovery_quota():
        assert independent_checks([check, check]) == [True, True]
    assert independent_checks([check, check]) == [False, False]
    assert adapter.quota_status()["ops_today"] == 9


def test_concurrent_verification_keeps_probe_order_and_confirmations():
    ready = threading.Barrier(3, timeout=5)

    def probe(spec):
        ready.wait()
        return ProbeResult(spec["result"], "mock")

    adapter = SimpleNamespace(mode="firebase", probe=probe)
    jobs = [({"kind": "firestore_get", "label": str(i), "expect": goal, "result": result}, None)
            for i, (goal, result) in enumerate([
                ("contained", "ACCESS_DENIED"), ("allowed", "ALLOWED"), ("allowed", "ALLOWED")
            ])]
    results = verification.run_probe_group(adapter, jobs, 5, 0)
    assert [(r["label"], r["attempts"], r["status"]) for r in results] == [
        ("0", 2, "PASS"), ("1", 2, "PASS"), ("2", 2, "PASS")
    ]


def test_only_expected_response_gets_short_delay(monkeypatch):
    sleeps = []
    monkeypatch.setattr(verification, "time", SimpleNamespace(sleep=sleeps.append))
    answers = iter(["THROTTLED", "NETWORK_ERROR", "ALLOWED", "ACCESS_DENIED", "ACCESS_DENIED"])
    adapter = SimpleNamespace(mode="firebase", probe=lambda _: ProbeResult(next(answers), "mock"))
    spec = {"kind": "firestore_get", "label": "test", "expect": "contained"}
    result = verification.run_probe(adapter, spec, 5, 1.5)
    assert sleeps == [1.5, 3.0, 6.0, 0.25]
    assert result["attempts"] == 5 and result["status"] == "PASS"
    adapter.probe = lambda _: ProbeResult("THROTTLED", "local limit", source="spark-quota-guard")
    blocked = verification.run_probe(adapter, spec, 5, 1.5)
    assert blocked["attempts"] == 1 and blocked["status"] == "UNKNOWN"


@pytest.mark.parametrize("fault", ["missing", "empty", "wrong_uid", "duplicate", "partial", "revoked", "disabled", "ok"])
def test_control_batch_checks_all_three_documents(monkeypatch, fault):
    cfg = Settings(mode="firebase", firebase_project_id="offline-lab")
    calls = []

    def post(url, json, timeout):
        calls.append(url)
        names = json["documents"]
        assert len(names) == 3 and url.endswith("/documents:batchGet")
        fields = [
            {"document_service_invoke": True, "logical_id": "document-caller"},
            {"disabled": fault == "disabled"},
            {"revoked_before_by_uid": {"u1": 100 if fault == "revoked" else 0}},
        ]
        rows = [{"found": {"name": name, "fields": {k: encode_firestore_value(v) for k, v in f.items()}}}
                for name, f in zip(names, fields)]
        if fault == "missing":
            rows[1] = {"missing": names[1]}
        if fault == "empty":
            rows[1]["found"].pop("fields")
        if fault == "wrong_uid":
            rows[1]["found"]["name"] += "other"
        if fault == "duplicate":
            rows[2] = rows[0]
        if fault == "partial":
            rows.pop()
        return SimpleNamespace(status_code=200, json=lambda: rows[::-1])

    monkeypatch.setattr(service, "admin_session", lambda _: SimpleNamespace(post=post))
    monkeypatch.setattr(service, "verify_firebase_id_token", lambda *_: {
        "sub": "u1", "email_verified": True, "aegistwin_lab": True, "auth_time": 90,
    })
    if fault == "ok":
        assert service._authorize_caller_live(cfg, "Bearer test", {})["logical_id"] == "document-caller"
    else:
        with pytest.raises(HTTPException) as exc:
            service._authorize_caller_live(cfg, "Bearer test", {})
        assert exc.value.status_code == (403 if fault in ("disabled", "revoked") else 503)
    assert len(calls) == 1


def test_version_conflict_remains_fail_closed():
    def patch(url, params, **kw):
        assert dict(params)["currentDocument.updateTime"] == "v1"
        return SimpleNamespace(status_code=412)

    with pytest.raises(RuntimeError, match="concurrency drift"):
        firebase_remediation._patch_firestore_doc(
            SimpleNamespace(patch=patch), "offline-lab", "(default)", "session_controls", "u1",
            {"disabled": True}, expected_update_time="v1",
        )
