"""Phase 7 automated integration tests: mocked Live GCP E2E workflows for all 4 scenarios & evidence/auth failure modes.

NOTE: Uses test-only injected GCP adapter doubles and local scripted Cloud Audit Log / Cloud Run entries.
Never hits real GCP endpoints and must never be reported as genuine Live GCP validation.
"""
from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import timedelta

from fastapi.testclient import TestClient

from app.adapters.fixture import FixtureLab, ProbeResult
from app.config import DATA_DIR, Settings
from app.core.lab_model import gcp_lab_map, utcnow
from app.database import session_scope
from app.main import create_app
from app.models import LateEvidenceSupplementRow, ScenarioRunRow
from app.schemas import ChangeOp
from app.services import incident_service, scenario_service
from app.services.runtime import get_runtime
from app.services.workflow_models import TERMINAL_WORKFLOW_STATUSES

PROJECT_ID = "aegistwin-gcp-mock"
PROJECT_NUM = "999888777666"
REGION = "us-central1"


class ScriptedGcpWorkflowAdapter(FixtureLab):
    """Test-only GCP adapter double simulating IAM discovery, etag mutations, and live probes offline."""

    mode = "gcp"

    def __init__(self, settings: Settings, *, fail_after: int | None = None, app_error_for_unauthorized: bool = False):
        super().__init__(settings, lab=gcp_lab_map(settings))
        self.fail_after = fail_after
        self._armed_count = 0
        self.app_error_for_unauthorized = app_error_for_unauthorized
        self.mutations: list[ChangeOp] = []
        self.probes_seen: list[dict] = []

    def caller_project(self) -> str:
        return PROJECT_ID

    def allowed_project(self) -> str:
        return PROJECT_ID

    def validate_operator(self) -> dict:
        ctrl = self.lab.sa_email("controller")
        return {
            "check": "operator identity",
            "status": "PASS",
            "project_id": PROJECT_ID,
            "project_number": PROJECT_NUM,
            "caller_principal": ctrl,
            "effective_principal": ctrl,
            "impersonated": True,
            "detail": f"Mocked controller {ctrl} authorized in {PROJECT_ID} (#{PROJECT_NUM})",
        }

    def monitoring_health(self, detailed: bool = False) -> dict:
        checks = [
            {"check": "Cloud Logging sink", "status": "PASS", "detail": "writer active -> aegistwin-audit-topic", "ok": True},
            {"check": "Pub/Sub subscription", "status": "PASS", "detail": "aegistwin-audit-sub backlog 0", "ok": True},
        ]
        out = {"mode": "gcp", "status": "PASS", "checks": checks}
        if detailed:
            out["extended_status"] = "PASS"
            out["extended_checks"] = checks
        return out

    def oracle_check(self, items: list[dict]) -> dict:
        return {"available": False, "reason": "mocked_test_adapter", "results": []}

    def test_identity_binding(self, principal: str, refresh: bool = False) -> dict:
        return {"principal": principal, "sa_email": self.lab.sa_email(principal), "status": "PASS", "detail": "mock test SA binding"}

    def test_client_bundle(self, principal: str):
        return {"principal": principal, "project_id": PROJECT_ID, "mock": True}

    def discover(self):
        env = super().discover()
        env.provider = "gcp"
        env.mode = "gcp"
        env.environment_id = self.settings.environment_id
        env.project_id = PROJECT_ID
        env.project_number = PROJECT_NUM
        env.region = REGION
        env.guardrail_visibility = "standalone_no_org"
        env.discovery_complete = True
        return env

    def baseline_environment(self):
        env = super().baseline_environment()
        env.provider = "gcp"
        env.mode = "gcp"
        env.environment_id = self.settings.environment_id
        env.project_id = PROJECT_ID
        env.project_number = PROJECT_NUM
        env.region = REGION
        env.guardrail_visibility = "standalone_no_org"
        return env

    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = False):
        if dry_run:
            return [{"op": o.op, "target": o.target, "role": o.role, "status": "dry_run"} for o in ops]
        out = []
        for op in ops:
            if self.fail_after is not None:
                if self._armed_count >= self.fail_after:
                    out.append({"op": op.op, "target": op.target, "role": op.role, "status": "failed", "error": "PermissionDenied"})
                    break
                self._armed_count += 1
            self.mutations.append(op)
            out.extend(super().apply_changes([op]))
        return out

    def probe(self, spec: dict) -> ProbeResult:
        self.probes_seen.append(dict(spec))
        res = super().probe(spec)
        if self.app_error_for_unauthorized and spec.get("kind") == "cloud_run_invoke" and res.outcome == "ACCESS_DENIED":
            return ProbeResult("APPLICATION_ERROR", "Cloud Run returned 500 handler failure", {"status_code": 500}, source="gcp-live")
        return ProbeResult(res.outcome, res.detail, res.response, source="gcp-live")


def _gcp_settings(tmp_path, *, evidence_timeout: float = 15.0, evidence_poll: float = 0.05, approval_ttl: int = 900) -> Settings:
    return Settings(
        mode="gcp",
        gcp_project_id=PROJECT_ID,
        gcp_project_number=PROJECT_NUM,
        gcp_region=REGION,
        controller_service_account=f"aegistwin-controller@{PROJECT_ID}.iam.gserviceaccount.com",
        reports_service_account=f"aegistwin-reports@{PROJECT_ID}.iam.gserviceaccount.com",
        document_service_account=f"aegistwin-document@{PROJECT_ID}.iam.gserviceaccount.com",
        analytics_service_account=f"aegistwin-analytics@{PROJECT_ID}.iam.gserviceaccount.com",
        document_caller_service_account=f"aegistwin-document-caller@{PROJECT_ID}.iam.gserviceaccount.com",
        sensitive_bucket="aegistwin-sensitive-mock",
        report_bucket="aegistwin-reports-mock",
        document_service="aegistwin-document-service",
        document_service_url="https://aegistwin-document-service-mock.a.run.app",
        logging_sink="aegistwin-audit-sink",
        pubsub_topic="aegistwin-audit-topic",
        pubsub_subscription="aegistwin-audit-sub",
        operator_secret="phase7-operator-secret",
        dry_run=False,
        approval_ttl_seconds=approval_ttl,
        live_evidence_timeout_seconds=evidence_timeout,
        live_evidence_poll_seconds=evidence_poll,
        verification_retries=2,
        verification_backoff_seconds=0.0,
        database_url=f"sqlite:///{(tmp_path / 'phase7_gcp.db').as_posix()}",
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports",
        fixture_dir=Settings().fixture_dir,
        event_poll_enabled=False,
    )


def _install_mock_activity(monkeypatch, activity_log: list[dict]):
    """Replace lab/scenarios.py network activity with stateful twin-checked scripted activity returning correlation IDs."""
    import sys
    from app.config import REPO_ROOT

    lab_dir = str(REPO_ROOT / "lab")
    if lab_dir not in sys.path:
        sys.path.insert(0, lab_dir)
    import scenarios as lab_scenarios  # type: ignore

    def _fake_run_activity(activity, clients, names, sa_emails, retries=1, wait=0.0, max_calls=40):
        rt = get_runtime()
        results = []
        issued = []
        for step in activity:
            ident = step["identity"]
            if step["call"] == "gcs_get_object":
                for k in step["keys"]:
                    pr = rt.adapter.probe({"kind": "gcs_get", "principal": ident, "resource": step["resource"], "object_name": k})
                    results.append({"step": f"storage.objects.get {k}", "outcome": pr.outcome, "detail": pr.detail, "request_id": f"corr-{uuid.uuid4().hex[:8]}"})
            elif step["call"] == "cloud_run_invoke":
                for cid in step["customer_ids"]:
                    pr = rt.adapter.probe({"kind": "cloud_run_invoke", "principal": ident, "customer_id": cid})
                    results.append({"step": f"run.routes.invoke {cid}", "outcome": pr.outcome, "detail": pr.detail, "request_id": f"corr-{uuid.uuid4().hex[:8]}"})
            elif step["call"] == "impersonate_then_firestore_get":
                pr = rt.adapter.probe({"kind": "impersonate_sa", "principal": ident, "target_sa": step["target_sa"]})
                imp_req = f"corr-{uuid.uuid4().hex[:8]}"
                results.append({"step": f"GenerateAccessToken {step['target_sa']}", "outcome": pr.outcome, "detail": pr.detail, "request_id": imp_req})
                if pr.outcome == "ALLOWED":
                    from app.core.threat_intelligence import credential_ref
                    from app.schemas import ImpersonationSession

                    tok_id = f"imp-{uuid.uuid4().hex[:10]}"
                    now = utcnow()
                    exp = now + timedelta(seconds=20)
                    imp_sess = ImpersonationSession(
                        id=credential_ref(tok_id),
                        target_service_account=step["target_sa"],
                        target_email=rt.lab.sa_email(step["target_sa"]),
                        source_identity=ident,
                        issued_at=now,
                        expires_at=exp,
                    )
                    issued.append({"id": tok_id, "target_service_account": step["target_sa"], "session": imp_sess, "expires_at": exp})
                    for cid in step["customer_ids"]:
                        pr_fs = rt.adapter.probe({"kind": "impersonation_token_use", "session": imp_sess, "resource": "firestore-db", "customer_id": cid})
                        results.append({"step": f"GetDocument {cid} (impersonated)", "outcome": pr_fs.outcome, "detail": pr_fs.detail, "request_id": f"corr-{uuid.uuid4().hex[:8]}"})
        payload = {"results": results, "issued_sessions": issued}
        activity_log.append({**payload, "issued_sessions": list(issued)})
        return payload

    monkeypatch.setattr(lab_scenarios, "run_activity", _fake_run_activity)


def _method_of(rec: dict) -> str:
    raw = (rec.get("protoPayload") or {}).get("methodName") or (rec.get("jsonPayload") or {}).get("event") or ""
    return {
        "document_service.process": "run.routes.invoke",
        "GenerateAccessToken": "iam.serviceAccounts.getAccessToken",
        "google.firestore.v1.Firestore.GetDocument": "datastore.entities.get",
        "google.firestore.v1.Firestore.RunQuery": "datastore.entities.list",
    }.get(raw, raw)


def _gcp_records_for_run(rt, scenario_num: int, run_id: str, activity_reqs: list[dict], *, session_id: str | None = None) -> list[dict]:
    """Build GCP LogEntry records (WITHOUT _aegis_exercise!) matching every activity_request."""
    raw = json.loads((DATA_DIR / "events" / scenario_service.DATASETS[f"scenario_{scenario_num}"]).read_text(encoding="utf-8"))
    now = utcnow()
    rendered = rt.lab.render(raw["records"])
    by_op: dict[str, list[dict]] = {}
    for rec in rendered:
        rec.pop("_offset_seconds", None)
        rec.pop("_aegis_exercise", None)
        op = _method_of(rec)
        if op in ("SetIamPolicy", "SetIAMPolicy"):
            continue
        by_op.setdefault(op, []).append(rec)

    out: list[dict] = []
    for idx, req in enumerate(activity_reqs):
        op_key = req.get("operation") or req.get("event_name") or ""
        pool = by_op.get(op_key) or next(iter(by_op.values()))
        rec = json.loads(json.dumps(pool[idx % len(pool)]))
        rec["timestamp"] = (now + timedelta(milliseconds=idx * 25)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["insertId"] = f"gcp-{run_id}-{idx}-{uuid.uuid4().hex[:6]}"
        if "protoPayload" in rec:
            rec["protoPayload"].setdefault("requestMetadata", {})["callerIp"] = "198.51.100.88"
            rec["trace"] = req["request_id"]
            resp = rec["protoPayload"].get("response")
            if isinstance(resp, dict) and "expireTime" in resp:
                resp["expireTime"] = (now + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if "_token_expires_at" in rec:
            rec["_token_expires_at"] = (now + timedelta(seconds=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if "httpRequest" in rec:
            rec["httpRequest"]["remoteIp"] = "198.51.100.88"
        if "jsonPayload" in rec:
            rec["jsonPayload"]["correlation_id"] = req["request_id"]
        out.append(rec)
    return out


def _wait_wf(client: TestClient, wf_id: str, states=TERMINAL_WORKFLOW_STATUSES | {"WAITING_FOR_AUTHORIZATION"}, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/workflows/{wf_id}").json()
        if r["status"] in states:
            return r
        time.sleep(0.04)
    raise AssertionError(
        f"workflow {wf_id} timed out waiting for {sorted(states)}; last status={r['status']} stage={r['stage']} "
        f"error={r.get('error_message')} evidence={r.get('evidence_progress')}"
    )


def _wait_for_stage(client: TestClient, wf_id: str, stage: str, timeout: float = 15.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = client.get(f"/api/workflows/{wf_id}").json()
        if r["stage"] == stage or r["status"] in TERMINAL_WORKFLOW_STATUSES:
            return r
        time.sleep(0.03)
    raise AssertionError(f"workflow {wf_id} never reached {stage}")


def _login(client: TestClient, secret: str = "phase7-operator-secret") -> str:
    r = client.post("/api/auth/login", json={"operator_name": "alice-secops", "secret": secret})
    assert r.status_code == 200, r.text
    csrf = r.json()["csrf_token"]
    client.headers["X-AegisTwin-CSRF"] = csrf
    rev = client.post("/api/lab/baseline/reverify", json={"reason": "phase7_test_setup"})
    assert rev.status_code == 200 and rev.json().get("verified") is True, rev.text
    return csrf


# ---------------------------------------------------------------------------- 4 Canonical Scenarios Mocked GCP E2E
def test_mocked_gcp_all_four_scenarios_e2e_with_authorization_and_resets(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    adapter = ScriptedGcpWorkflowAdapter(cfg)
    activity_log: list[dict] = []
    _install_mock_activity(monkeypatch, activity_log)

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()

        for sc_num, sc_id in [
            (1, "excessive_storage_access"),
            (2, "risky_service_account_impersonation"),
            (3, "unauthorized_cloud_run_invocation"),
            (4, "abnormal_data_collection"),
        ]:
            prv_resp = client.post(f"/api/scenarios/{sc_id}/workflow/preview", json={"reenable_service_accounts": True})
            assert prv_resp.status_code == 200, prv_resp.text
            prv = prv_resp.json()
            assert prv["eligible"] is True
            assert prv["blockers"] == []
            if sc_id == "abnormal_data_collection":
                assert prv["disruption_disclosure"] is not None
                assert prv["disruption_disclosure"]["expected_weight"] == 0.80

            max_dis = 0.25 if sc_id == "abnormal_data_collection" else 0.50
            start = client.post(
                f"/api/scenarios/{sc_id}/workflow/start",
                json={
                    "idempotency_key": f"p7-{sc_id}-001",
                    "preview_id": prv["preview_id"],
                    "approved_by": "alice-secops",
                    "acknowledge": True,
                    "scope_mode": "activation_and_containment",
                    "max_disruption": max_dis,
                    "reenable_service_accounts": True,
                },
            )
            assert start.status_code == 202, start.text
            wf_id = start.json()["workflow_id"]

            wf_wait = _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")
            assert wf_wait["stage"] == "WAITING_FOR_EVIDENCE"
            run_id = wf_wait["run_id"]
            assert run_id

            with session_scope() as db:
                rrow = db.query(ScenarioRunRow).filter_by(run_id=run_id).one()
                reqs = json.loads(rrow.details_json)["activity_requests"]
            gcp_recs = _gcp_records_for_run(rt, sc_num, run_id, reqs)

            decoy = json.loads(json.dumps(gcp_recs[0]))
            decoy["insertId"] = f"decoy-{uuid.uuid4().hex[:6]}"
            if "protoPayload" in decoy:
                decoy["protoPayload"].setdefault("authenticationInfo", {})["principalEmail"] = f"stranger@{PROJECT_ID}.iam.gserviceaccount.com"
                decoy["protoPayload"].setdefault("metadata", {})["request_id"] = "corr-unrelated-000"
            if "jsonPayload" in decoy:
                decoy["jsonPayload"]["authenticated_principal"] = f"stranger@{PROJECT_ID}.iam.gserviceaccount.com"
                decoy["jsonPayload"]["correlation_id"] = "corr-unrelated-000"

            half = max(1, len(gcp_recs) // 2)
            batch1 = [decoy] + list(reversed(gcp_recs[half:]))
            batch2 = gcp_recs[:half] + [gcp_recs[0]]

            def _feed_delayed(b1=batch1, b2=batch2, runtime=rt):
                time.sleep(0.15)
                incident_service.ingest_records(runtime, b1, "live")
                time.sleep(0.15)
                incident_service.ingest_records(runtime, b2, "live")

            t = threading.Thread(target=_feed_delayed, daemon=True)
            t.start()

            if sc_id == "abnormal_data_collection":
                wf_paused = _wait_wf(client, wf_id)
                assert wf_paused["stage"] == "WAITING_FOR_CONTAINMENT_AUTHORIZATION", (
                    wf_paused["status"], wf_paused["stage"], wf_paused["error_message"], wf_paused.get("evidence_progress"))
                pending = wf_paused["pending_authorization"]
                assert pending["simulation_id"] == wf_paused["simulation_id"]
                assert pending["disruption"] >= 0.79

                auth_r = client.post(
                    f"/api/workflows/{wf_id}/authorize",
                    json={
                        "purpose": "containment",
                        "approved_by": "alice-secops",
                        "acknowledge": True,
                        "simulation_id": pending["simulation_id"],
                        "strategy_id": pending["strategy_id"],
                        "max_disruption": 0.85,
                    },
                )
                assert auth_r.status_code == 200, auth_r.text

            wf_done = _wait_wf(client, wf_id)
            t.join(timeout=2.0)

            assert wf_done["status"] == "COMPLETED", (sc_id, wf_done["error_message"], wf_done.get("evidence_progress"))
            assert wf_done["stage"] == "REPORT_READY"
            assert wf_done["report_status"] == "READY"
            assert wf_done["security_status"] == "PASS"
            assert wf_done["stage_states"]["VALIDATING_CONTAINMENT_AUTHORIZATION"]["status"] == "COMPLETED"

            rep = client.get(f"/api/workflows/{wf_id}/report").json()
            assert rep["mode"] == "gcp"
            assert rep["report_type"] == "Live GCP"
            assert rep["workflow"]["security_status"] == "PASS"

            ver_res = rep["sections"]["verification"]["result"]
            svcs = {s["id"]: s["status"] for s in ver_res["services"]}
            if sc_id == "abnormal_data_collection":
                assert wf_done["outcome"] == "CONTAINED_WITH_DISRUPTION"
                assert wf_done["availability_status"] == "FAIL"
                assert svcs["reporting-service"] == "PASS"
                assert svcs["document-service"] == "FAIL"
            else:
                assert wf_done["outcome"] == "CONTAINED"
                assert wf_done["availability_status"] == "PASS"

            rst = client.post(
                "/api/lab/reset",
                json={"idempotency_key": f"p7-rst-{sc_id}", "approved_by": "alice-secops", "acknowledge": True, "reenable_service_accounts": True},
            )
            assert rst.status_code == 200, rst.text
            reset = rst.json()
            # The short-lived Scenario 2 token can expire naturally during a slow
            # test run. Both outcomes are valid if no known credential can still
            # reach a critical resource and any retained protection is active.
            assert reset["outcome"] in {"RESET_VERIFIED", "RESET_VERIFIED_WITH_TEMPORARY_PROTECTION"}
            assert reset["baseline_verified"] is True
            assert all(not session["reachable_critical"] and not session["unknown_critical"] for session in reset["known_sessions"])

            ctx = client.get("/api/lab/context").json()
            assert ctx["active_run_id"] is None
            if reset["outcome"] == "RESET_VERIFIED_WITH_TEMPORARY_PROTECTION":
                assert ctx["lab_health"] == "BASELINE_WITH_TEMPORARY_PROTECTION"
                assert reset["temporary_protection"] is True
                assert rt.environment(fresh=True).identity("analytics").disabled
            else:
                assert ctx["lab_health"] == "BASELINE_VERIFIED"
                assert reset["temporary_protection"] is False

            late_rec = {**gcp_recs[0], "insertId": f"late-{uuid.uuid4().hex[:8]}"}
            incident_service.ingest_records(rt, [late_rec], "live")
            with session_scope() as db:
                supps = db.query(LateEvidenceSupplementRow).filter_by(run_id=run_id).all()
                assert supps or rep["content_digest"] == client.get(f"/api/workflows/{wf_id}/report").json()["content_digest"]


# ---------------------------------------------------------------------------- Failure & edge cases in mocked GCP mode
def test_mocked_gcp_evidence_timeout_preserves_run_and_blocks_containment(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path, evidence_timeout=0.35, evidence_poll=0.05)
    adapter = ScriptedGcpWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        prv = client.post("/api/scenarios/excessive_storage_access/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/excessive_storage_access/workflow/start",
            json={"idempotency_key": "p7-timeout-001", "preview_id": prv["preview_id"], "approved_by": "alice", "acknowledge": True},
        ).json()["workflow_id"]
        wf = _wait_wf(client, wf_id)
        assert wf["status"] == "TIMED_OUT"
        assert wf["stage"] == "REPORT_READY"
        assert wf["executed_strategy_id"] is None
        assert wf["run_id"] is not None
        ctx = client.get("/api/lab/context").json()
        assert ctx["recovery"]["required"] is True
        assert ctx["lab_health"] == "RECOVERY_REQUIRED"


def test_mocked_gcp_drift_invalidates_authorization_and_recalculates_simulation(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    adapter = ScriptedGcpWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()
        prv = client.post("/api/scenarios/unauthorized_cloud_run_invocation/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/unauthorized_cloud_run_invocation/workflow/start",
            json={
                "idempotency_key": "p7-drift-001",
                "preview_id": prv["preview_id"],
                "approved_by": "alice",
                "acknowledge": True,
                "scope_mode": "activation_only",
            },
        ).json()["workflow_id"]
        wf_wait = _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")
        run_id = wf_wait["run_id"]
        with session_scope() as db:
            reqs = json.loads(db.query(ScenarioRunRow).filter_by(run_id=run_id).one().details_json)["activity_requests"]
        incident_service.ingest_records(rt, _gcp_records_for_run(rt, 3, run_id, reqs), "live")

        wf_paused = _wait_wf(client, wf_id, {"WAITING_FOR_AUTHORIZATION"})
        assert wf_paused["stage"] == "WAITING_FOR_CONTAINMENT_AUTHORIZATION"
        old_sim_id = wf_paused["simulation_id"]
        pending = wf_paused["pending_authorization"]

        # Unexpected drift happens on GCP right before operator authorizes: grant sensitive-bucket viewer to reports
        adapter.apply_changes([
            ChangeOp(
                op="add_iam_binding_member",
                target="sensitive-bucket",
                target_type="bucket",
                role="roles/storage.objectViewer",
                member=f"serviceAccount:{rt.lab.sa_email('reports')}",
            )
        ])

        auth_r = client.post(
            f"/api/workflows/{wf_id}/authorize",
            json={
                "purpose": "containment",
                "approved_by": "alice",
                "acknowledge": True,
                "simulation_id": pending["simulation_id"],
                "strategy_id": pending["strategy_id"],
                "max_disruption": 0.9,
            },
        )
        assert auth_r.status_code == 200
        time.sleep(0.3)
        wf_after = _wait_wf(client, wf_id, {"WAITING_FOR_AUTHORIZATION"})
        assert wf_after["stage"] == "WAITING_FOR_CONTAINMENT_AUTHORIZATION"
        assert wf_after["simulation_id"] != old_sim_id

        p2 = wf_after["pending_authorization"]
        auth2 = client.post(
            f"/api/workflows/{wf_id}/authorize",
            json={
                "purpose": "containment",
                "approved_by": "alice",
                "acknowledge": True,
                "simulation_id": p2["simulation_id"],
                "strategy_id": p2["strategy_id"],
                "max_disruption": 0.9,
            },
        )
        assert auth2.status_code == 200
        wf_final = _wait_wf(client, wf_id)
        assert wf_final["status"] == "COMPLETED"
        assert wf_final["security_status"] == "PASS"


def test_mocked_gcp_partial_containment_marks_recovery_required_not_success(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path)
    adapter = ScriptedGcpWorkflowAdapter(cfg)
    activity_log: list[dict] = []
    _install_mock_activity(monkeypatch, activity_log)

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()
        prv = client.post("/api/scenarios/excessive_storage_access/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/excessive_storage_access/workflow/start",
            json={
                "idempotency_key": "p7-partial-001",
                "preview_id": prv["preview_id"],
                "approved_by": "alice",
                "acknowledge": True,
                "scope_mode": "activation_and_containment",
            },
        ).json()["workflow_id"]
        wf_wait = _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")
        run_id = wf_wait["run_id"]
        # Add a second non-baseline binding on sensitive-bucket so RESTORE_IAM_BINDINGS has 2 ops
        adapter.apply_changes([
            ChangeOp(
                op="add_iam_binding_member",
                target="sensitive-bucket",
                target_type="bucket",
                role="roles/storage.objectAdmin",
                member=f"serviceAccount:{rt.lab.sa_email('reports')}",
            )
        ])
        adapter.fail_after = 1  # Op #1 removes one binding; op #2 fails PermissionDenied!
        with session_scope() as db:
            reqs = json.loads(db.query(ScenarioRunRow).filter_by(run_id=run_id).one().details_json)["activity_requests"]
        incident_service.ingest_records(rt, _gcp_records_for_run(rt, 1, run_id, reqs), "live")

        wf_done = _wait_wf(client, wf_id)
        summary = (wf_done["status"], wf_done["outcome"], wf_done["error_code"], wf_done["error_message"], wf_done["security_status"])
        assert wf_done["stage"] == "REPORT_READY", summary
        assert wf_done["security_status"] == "FAIL", summary
        assert wf_done["outcome"] == "PARTIALLY_CONTAINED", summary
        assert client.get("/api/lab/context").json()["recovery"]["required"] is True


def test_mocked_gcp_coordinated_reset_during_evidence_wait_cancels_cleanly(tmp_path, monkeypatch):
    cfg = _gcp_settings(tmp_path, evidence_timeout=30.0, evidence_poll=0.1)
    adapter = ScriptedGcpWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        prv = client.post("/api/scenarios/excessive_storage_access/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/excessive_storage_access/workflow/start",
            json={"idempotency_key": "p7-wait-rst-001", "preview_id": prv["preview_id"], "approved_by": "alice", "acknowledge": True},
        ).json()["workflow_id"]
        _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")

        rst = client.post(
            "/api/lab/reset",
            json={
                "idempotency_key": "p7-wait-rst-exec",
                "approved_by": "alice",
                "acknowledge": True,
                "coordinate_active_workflow": True,
            },
        )
        assert rst.status_code == 200, rst.text
        assert rst.json()["outcome"] == "RESET_VERIFIED"
        assert rst.json()["coordinated_workflow_id"] == wf_id
        wf_after = _wait_wf(client, wf_id)
        assert wf_after["status"] == "CANCELLED"
        assert wf_after["report_status"] == "READY"
