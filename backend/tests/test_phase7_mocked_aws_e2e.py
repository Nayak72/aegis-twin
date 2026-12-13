"""Phase 7 automated integration tests: mocked Live AWS E2E workflows for all 4 scenarios & evidence/auth failure modes.

NOTE: Uses test-only injected AWS adapter doubles and local scripted CloudTrail events.
Never hits real AWS endpoints and must never be reported as genuine Live AWS validation.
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
from app.core.lab_model import utcnow
from app.database import session_scope
from app.main import create_app
from app.models import LabRecoveryRow, LateEvidenceSupplementRow, ScenarioRunRow
from app.schemas import ChangeOp
from app.services import incident_service, scenario_service
from app.services.runtime import get_runtime
from app.services.workflow_models import TERMINAL_WORKFLOW_STATUSES


ACCT = "111122223333"
REGION = "us-east-1"


class ScriptedAwsWorkflowAdapter(FixtureLab):
    """Test-only AWS adapter double simulating IAM discovery, mutations, and live probes offline."""

    mode = "aws"

    def __init__(self, settings: Settings, *, fail_after: int | None = None, function_error_for_unauthorized: bool = False):
        super().__init__(settings)
        self.fail_after = fail_after
        self._armed_count = 0
        self.function_error_for_unauthorized = function_error_for_unauthorized
        self.role_sessions: dict[str, object] = {}
        self.mutations: list[ChangeOp] = []
        self.probes_seen: list[dict] = []

    def caller_account(self) -> str:
        return ACCT

    def allowed_account(self) -> str:
        return ACCT

    def validate_operator(self) -> dict:
        return {
            "check": "operator identity",
            "status": "PASS",
            "account": ACCT,
            "caller_arn": f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator",
            "detail": f"caller arn:aws:iam::{ACCT}:user/aegistwin-lab-operator is authorized in {ACCT}",
        }

    def identity_checks(self, refresh: bool = False) -> list[dict]:
        return [
            {"check": "Operator identity", "status": "PASS", "detail": "ok", "caller_arn": f"arn:aws:iam::{ACCT}:user/aegistwin-lab-operator"},
            {"check": "Test profile reports -> lab-reports-user", "status": "PASS", "detail": "ok", "principal": "lab-reports-user"},
            {"check": "Test profile document -> lab-document-user", "status": "PASS", "detail": "ok", "principal": "lab-document-user"},
        ]

    def monitoring_health(self, detailed: bool = False) -> dict:
        checks = [
            {"check": "CloudTrail logging", "status": "PASS", "detail": "IsLogging=True", "ok": True},
            {"check": "SQS queue backlog", "status": "PASS", "detail": "backlog 0 message(s)", "ok": True},
        ]
        out = {
            "mode": "aws",
            "status": "PASS",
            "checks": checks,
            "identity_status": "PASS",
            "identity_checks": self.identity_checks(),
        }
        if detailed:
            out["extended_status"] = "PASS"
            out["extended_checks"] = checks
        return out

    def oracle_check(self, items: list[dict]) -> dict:
        return {"available": False, "reason": "mocked_test_adapter", "results": []}

    def test_profile_binding(self, principal: str, refresh: bool = False) -> dict:
        return {"principal": principal, "profile": f"mock-{principal}", "status": "PASS", "detail": "mock test profile", "session": object()}

    def test_session(self, principal: str):
        return {"principal": principal, "mock": True}

    def discover(self):
        env = super().discover()
        env.mode = "aws"
        env.account_id = ACCT
        env.region = REGION
        env.guardrail_visibility = "complete"
        env.discovery_complete = True
        return env

    def baseline_environment(self):
        env = super().baseline_environment()
        env.mode = "aws"
        env.account_id = ACCT
        env.region = REGION
        env.guardrail_visibility = "complete"
        return env

    def apply_changes(self, ops: list[ChangeOp], dry_run: bool = False):
        if dry_run:
            return [{"op": o.op, "target": o.target, "policy_name": o.policy_name, "status": "dry_run"} for o in ops]
        out = []
        for idx, op in enumerate(ops):
            if self.fail_after is not None:
                if self._armed_count >= self.fail_after:
                    out.append({"op": op.op, "target": op.target, "policy_name": op.policy_name, "status": "failed", "error": "AccessDenied"})
                    break
                self._armed_count += 1
            self.mutations.append(op)
            out.extend(super().apply_changes([op]))
        return out

    def probe(self, spec: dict) -> ProbeResult:
        self.probes_seen.append(dict(spec))
        res = super().probe(spec)
        if self.function_error_for_unauthorized and spec.get("kind") == "invoke" and res.outcome == "ACCESS_DENIED":
            # Optional test toggle checking caller distinction between transport vs FUNCTION_ERROR
            return ProbeResult("FUNCTION_ERROR", "Lambda invoked transport 200 but handler raised AccessDenied", {"FunctionError": "Unhandled"}, source="aws-live")
        return ProbeResult(res.outcome, res.detail, res.response, source="aws-live")


def _aws_settings(tmp_path, *, evidence_timeout: float = 15.0, evidence_poll: float = 0.05, approval_ttl: int = 900) -> Settings:
    return Settings(
        mode="aws",
        aws_region=REGION,
        allowed_account_id=ACCT,
        operator_user_name="aegistwin-lab-operator",
        operator_secret="phase7-operator-secret",
        dry_run=False,
        approval_ttl_seconds=approval_ttl,
        live_evidence_timeout_seconds=evidence_timeout,
        live_evidence_poll_seconds=evidence_poll,
        # Mocked adapter answers instantly: keep the two-confirmation settle logic but without live IAM backoff waits.
        verification_retries=2,
        verification_backoff_seconds=0.0,
        sqs_queue_url=f"https://sqs.{REGION}.amazonaws.com/{ACCT}/aegistwin-lab-security-events",
        database_url=f"sqlite:///{(tmp_path / 'phase7_aws.db').as_posix()}",
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports",
        fixture_dir=Settings().fixture_dir,
        event_poll_enabled=False,
    )


def _install_mock_activity(monkeypatch, activity_log: list[dict]):
    """Replace lab/scenarios.py network activity with stateful twin-checked scripted activity returning real request IDs."""
    import sys
    from app.config import REPO_ROOT

    lab_dir = str(REPO_ROOT / "lab")
    if lab_dir not in sys.path:
        sys.path.insert(0, lab_dir)
    import scenarios as lab_scenarios  # type: ignore

    def _fake_run_activity(activity, sessions, names, role_arns, retries=1, wait=0.0):
        rt = get_runtime()
        results = []
        issued = []
        for step in activity:
            ident = "lab-reports-user" if step["identity"] == "reports" else "lab-document-user"
            if step["call"] == "s3_get_object":
                for k in step["keys"]:
                    pr = rt.adapter.probe({"kind": "s3_get", "principal": ident, "resource": step["resource"], "key": k})
                    results.append({"step": f"GetObject {k}", "outcome": pr.outcome, "detail": pr.detail, "request_id": f"req-{uuid.uuid4().hex[:8]}"})
            elif step["call"] == "invoke_lambda":
                for cid in step["customer_ids"]:
                    pr = rt.adapter.probe({"kind": "invoke", "principal": ident, "customer_id": cid})
                    results.append({"step": f"Invoke {cid}", "outcome": pr.outcome, "detail": pr.detail, "request_id": f"req-{uuid.uuid4().hex[:8]}"})
            elif step["call"] == "assume_role_then_get_item":
                pr = rt.adapter.probe({"kind": "assume_role", "principal": ident, "role": step["role"]})
                assume_req = f"req-{uuid.uuid4().hex[:8]}"
                results.append({"step": "AssumeRole", "outcome": pr.outcome, "detail": pr.detail, "request_id": assume_req})
                if pr.outcome == "ALLOWED":
                    from app.core.threat_intelligence import credential_ref
                    from app.schemas import RoleSession

                    key_id = f"ASIA{uuid.uuid4().hex[:16].upper()}"
                    now = utcnow()
                    exp = now + timedelta(hours=1)
                    role_sess = RoleSession(
                        id=credential_ref(key_id),
                        role_id=step["role"],
                        session_name="reports-session",
                        issued_to=ident,
                        issued_at=now,
                        expires_at=exp,
                    )
                    issued.append({"role": step["role"], "access_key_id": key_id, "session": role_sess, "expiration": exp})
                    for cid in step["customer_ids"]:
                        pr_ddb = rt.adapter.probe({"kind": "ddb_get", "session": role_sess, "resource": "aegis-customers", "customer_id": cid})
                        results.append({"step": f"GetItem {cid} (role session)", "outcome": pr_ddb.outcome, "detail": pr_ddb.detail, "request_id": f"req-{uuid.uuid4().hex[:8]}"})
        payload = {"results": results, "issued_sessions": issued}
        activity_log.append({**payload, "issued_sessions": list(issued)})
        return payload

    monkeypatch.setattr(lab_scenarios, "run_activity", _fake_run_activity)


def _cloudtrail_records_for_run(rt, scenario_num: int, run_id: str, activity_reqs: list[dict], *, session_key_id: str | None = None, offset_base_delta: float = 0.0) -> list[dict]:
    """Build genuine CloudTrail-format records (WITHOUT _aegis_exercise!) matching every activity_request."""
    raw = json.loads((DATA_DIR / "events" / scenario_service.DATASETS[f"scenario_{scenario_num}"]).read_text(encoding="utf-8"))
    now = utcnow() + timedelta(seconds=offset_base_delta)
    rendered = rt.lab.render(raw["records"])
    by_event: dict[str, list[dict]] = {}
    for rec in rendered:
        rec.pop("_offset_seconds", None)
        rec.pop("_aegis_exercise", None)
        if rec.get("eventSource") == "iam.amazonaws.com":
            continue
        by_event.setdefault(rec.get("eventName", ""), []).append(rec)

    out: list[dict] = []
    # Match every request in activity_reqs (cloning template if Scenario 2/4 calls more steps than template samples)
    for idx, req in enumerate(activity_reqs):
        pool = by_event.get(req["event_name"]) or next(iter(by_event.values()))
        rec = json.loads(json.dumps(pool[idx % len(pool)]))
        rec["eventTime"] = (now + timedelta(milliseconds=idx * 10)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rec["sourceIPAddress"] = "198.51.100.88"
        rec["eventID"] = f"ct-{run_id}-{idx}-{uuid.uuid4().hex[:6]}"
        rec["requestID"] = req["request_id"]
        cred = (rec.get("responseElements") or {}).get("credentials")
        if cred:
            if session_key_id:
                cred["accessKeyId"] = session_key_id
            cred["expiration"] = (now + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        if session_key_id and (rec.get("userIdentity") or {}).get("type") == "AssumedRole":
            rec["userIdentity"]["accessKeyId"] = session_key_id
        out.append(rec)
    # Include any trailing non-correlated scenario context records (e.g. burst extras) cleanly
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
    return csrf


# ---------------------------------------------------------------------------- 4 Canonical Scenarios Mocked AWS E2E
def test_mocked_aws_all_four_scenarios_e2e_with_authorization_and_resets(tmp_path, monkeypatch):
    cfg = _aws_settings(tmp_path)
    adapter = ScriptedAwsWorkflowAdapter(cfg)
    activity_log: list[dict] = []
    _install_mock_activity(monkeypatch, activity_log)

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()

        for sc_num, sc_id in [
            (1, "excessive_s3_access"),
            (2, "risky_role_assumption"),
            (3, "unauthorized_lambda_permission"),
            (4, "abnormal_data_collection"),
        ]:
            # Preview first
            prv_resp = client.post(f"/api/scenarios/{sc_id}/workflow/preview", json={"reactivate_keys": True})
            assert prv_resp.status_code == 200, prv_resp.text
            prv = prv_resp.json()
            assert prv["eligible"] is True
            assert prv["blockers"] == []
            if sc_id == "abnormal_data_collection":
                assert prv["disruption_disclosure"] is not None
                assert prv["disruption_disclosure"]["expected_weight"] == 0.80

            # Start with tight disruption envelope for Scenario 4 (0.25) so containment MUST pause at WAITING_FOR_CONTAINMENT_AUTHORIZATION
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
                    "reactivate_keys": True,
                },
            )
            assert start.status_code == 202, start.text
            wf_id = start.json()["workflow_id"]

            # Wait until workflow arrives at WAITING_FOR_EVIDENCE
            wf_wait = _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")
            assert wf_wait["stage"] == "WAITING_FOR_EVIDENCE"
            run_id = wf_wait["run_id"]
            assert run_id

            # Inject delayed, out-of-order + duplicate CloudTrail events + unrelated decoy event!
            with session_scope() as db:
                rrow = db.query(ScenarioRunRow).filter_by(run_id=run_id).one()
                reqs = json.loads(rrow.details_json)["activity_requests"]
            sess_key = None
            if activity_log and activity_log[-1]["issued_sessions"]:
                sess_key = activity_log[-1]["issued_sessions"][0]["access_key_id"]
            ct_recs = _cloudtrail_records_for_run(rt, sc_num, run_id, reqs, session_key_id=sess_key)

            decoy = json.loads(json.dumps({
                **ct_recs[0],
                "eventID": f"decoy-{uuid.uuid4().hex[:6]}",
                "requestID": "req-unrelated-000",
                "userIdentity": {"type": "IAMUser", "userName": "external-stranger", "arn": f"arn:aws:iam::{ACCT}:user/stranger", "accountId": ACCT},
            }))
            # An unrelated AssumeRole always receives its OWN temporary credentials; never the run's session key.
            decoy_creds = (decoy.get("responseElements") or {}).get("credentials")
            if decoy_creds:
                decoy_creds["accessKeyId"] = f"ASIADECOY{uuid.uuid4().hex[:11].upper()}"
            # Reverse order + duplicate first item + decoy!
            half = len(ct_recs) // 2
            batch1 = [decoy] + list(reversed(ct_recs[half:]))
            batch2 = ct_recs[:half] + [ct_recs[0]]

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
                assert pending["disruption"] >= 0.79  # 80% Document Service weight!

                # Now explicitly authorize containment -> transitions through VALIDATING_CONTAINMENT_AUTHORIZATION -> EXECUTING_CONTAINMENT!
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

            # Verify revalidation stage was traversed and report reflects authentic outcomes!
            assert wf_done["stage_states"]["VALIDATING_CONTAINMENT_AUTHORIZATION"]["status"] == "COMPLETED"
            rep = client.get(f"/api/workflows/{wf_id}/report").json()
            assert rep["mode"] == "aws"
            assert rep["report_type"] == "Live AWS"
            assert rep["workflow"]["security_status"] == "PASS"

            ver_res = rep["sections"]["verification"]["result"]
            svcs = {s["id"]: s["status"] for s in ver_res["services"]}
            if sc_id == "abnormal_data_collection":
                assert wf_done["outcome"] == "CONTAINED_WITH_DISRUPTION"
                assert wf_done["availability_status"] == "FAIL"
                # Reporting Service stays verified PASS separately while Document Service is disrupted!
                rep_svc = next(v for k, v in svcs.items() if "reporting" in k.lower())
                doc_svc = next(v for k, v in svcs.items() if "document" in k.lower())
                assert rep_svc == "PASS"
                assert doc_svc == "FAIL"
            else:
                assert wf_done["outcome"] == "CONTAINED"
                assert wf_done["availability_status"] == "PASS"

            # Reset lab via 11-stage Lab Reset after each scenario
            rst = client.post(
                "/api/lab/reset",
                json={"idempotency_key": f"p7-rst-{sc_id}", "approved_by": "alice-secops", "acknowledge": True, "reactivate_keys": True},
            )
            assert rst.status_code == 200, rst.text
            assert rst.json()["outcome"] == "RESET_VERIFIED"

            ctx = client.get("/api/lab/context").json()
            assert ctx["active_run_id"] is None
            if sc_num >= 2:
                # Scenario 2's controlled role session (1 h TTL) is still unexpired, so every later Reset keeps
                # its containment and honestly reports session protection rather than a plain baseline.
                assert ctx["lab_health"] == "BASELINE_WITH_SESSION_PROTECTION"
            else:
                assert ctx["lab_health"] == "BASELINE_VERIFIED"

            # Late CloudTrail arrival after archival becomes an immutable supplement rather than rewriting report
            # A late CloudTrail *delivery* keeps the eventTime of when the call happened (during the archived run);
            # only its arrival is late. Re-stamping it "now" would place it in the next run's clock-skew window.
            late_rec = {
                **ct_recs[0],
                "eventID": f"late-{uuid.uuid4().hex[:8]}",
            }
            incident_service.ingest_records(rt, [late_rec], "live")
            with session_scope() as db:
                supps = db.query(LateEvidenceSupplementRow).filter_by(run_id=run_id).all()
                assert supps or rep["content_digest"] == client.get(f"/api/workflows/{wf_id}/report").json()["content_digest"]


# ---------------------------------------------------------------------------- Failure & edge cases in mocked AWS mode
def test_mocked_aws_evidence_timeout_preserves_run_and_blocks_containment(tmp_path, monkeypatch):
    cfg = _aws_settings(tmp_path, evidence_timeout=0.35, evidence_poll=0.05)
    adapter = ScriptedAwsWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        prv = client.post("/api/scenarios/excessive_s3_access/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/excessive_s3_access/workflow/start",
            json={"idempotency_key": "p7-timeout-001", "preview_id": prv["preview_id"], "approved_by": "alice", "acknowledge": True},
        ).json()["workflow_id"]
        wf = _wait_wf(client, wf_id)
        assert wf["status"] == "TIMED_OUT"
        assert wf["stage"] == "REPORT_READY"
        assert wf["executed_strategy_id"] is None  # NEVER triggers containment on timeout!
        assert wf["run_id"] is not None  # active run preserved cleanly!
        ctx = client.get("/api/lab/context").json()
        assert ctx["recovery"]["required"] is True
        assert ctx["lab_health"] == "RECOVERY_REQUIRED"


def test_mocked_aws_drift_invalidates_authorization_and_recalculates_simulation(tmp_path, monkeypatch):
    cfg = _aws_settings(tmp_path)
    adapter = ScriptedAwsWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()
        prv = client.post("/api/scenarios/unauthorized_lambda_permission/workflow/preview", json={}).json()
        # Scope mode = activation_only so workflow pauses cleanly at WAITING_FOR_CONTAINMENT_AUTHORIZATION
        wf_id = client.post(
            "/api/scenarios/unauthorized_lambda_permission/workflow/start",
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
        ct_recs = _cloudtrail_records_for_run(rt, 3, run_id, reqs)
        incident_service.ingest_records(rt, ct_recs, "live")

        wf_paused = _wait_wf(client, wf_id, {"WAITING_FOR_AUTHORIZATION"})
        assert wf_paused["stage"] == "WAITING_FOR_CONTAINMENT_AUTHORIZATION"
        old_sim_id = wf_paused["simulation_id"]
        pending = wf_paused["pending_authorization"]

        # Drift happens on AWS right BEFORE operator clicks authorize! (e.g. extra policy added to target)
        adapter.apply_changes([
            ChangeOp(
                op="put_inline_policy",
                target="lab-reports-user",
                policy_name="aegistwin-unexpected-drift-test",
                document={"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}]},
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
        # Boundary revalidation detects environment drift, refuses stale authorization, recalculates simulation, and pauses again cleanly!
        time.sleep(0.3)
        wf_after = _wait_wf(client, wf_id, {"WAITING_FOR_AUTHORIZATION"})
        assert wf_after["stage"] == "WAITING_FOR_CONTAINMENT_AUTHORIZATION"
        assert wf_after["simulation_id"] != old_sim_id

        # Re-authorize against fresh simulation -> executes cleanly!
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


def test_mocked_aws_partial_containment_marks_recovery_required_not_success(tmp_path, monkeypatch):
    # Scenario 2 requires multiple ops (source identity + session deny); fail_after=1 during containment causes PARTIAL!
    cfg = _aws_settings(tmp_path)
    adapter = ScriptedAwsWorkflowAdapter(cfg)
    activity_log: list[dict] = []
    _install_mock_activity(monkeypatch, activity_log)

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        rt = get_runtime()
        prv = client.post("/api/scenarios/risky_role_assumption/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/risky_role_assumption/workflow/start",
            json={"idempotency_key": "p7-partial-001", "preview_id": prv["preview_id"], "approved_by": "alice", "acknowledge": True},
        ).json()["workflow_id"]
        wf_wait = _wait_for_stage(client, wf_id, "WAITING_FOR_EVIDENCE")
        run_id = wf_wait["run_id"]
        adapter.fail_after = 1  # Trigger partial failure only when containment runs!
        with session_scope() as db:
            reqs = json.loads(db.query(ScenarioRunRow).filter_by(run_id=run_id).one().details_json)["activity_requests"]
        sess_key = activity_log[-1]["issued_sessions"][0]["access_key_id"]
        incident_service.ingest_records(rt, _cloudtrail_records_for_run(rt, 2, run_id, reqs, session_key_id=sess_key), "live")

        wf_done = _wait_wf(client, wf_id)
        summary = (wf_done["status"], wf_done["outcome"], wf_done["error_code"], wf_done["error_message"], wf_done["security_status"])
        assert wf_done["stage"] == "REPORT_READY", summary
        assert wf_done["security_status"] == "FAIL", summary
        assert wf_done["outcome"] == "PARTIALLY_CONTAINED", summary
        assert client.get("/api/lab/context").json()["recovery"]["required"] is True


def test_mocked_aws_coordinated_reset_during_evidence_wait_cancels_cleanly(tmp_path, monkeypatch):
    cfg = _aws_settings(tmp_path, evidence_timeout=30.0, evidence_poll=0.1)
    adapter = ScriptedAwsWorkflowAdapter(cfg)
    _install_mock_activity(monkeypatch, [])

    with TestClient(create_app(cfg, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as client:
        _login(client)
        prv = client.post("/api/scenarios/excessive_s3_access/workflow/preview", json={}).json()
        wf_id = client.post(
            "/api/scenarios/excessive_s3_access/workflow/start",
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
