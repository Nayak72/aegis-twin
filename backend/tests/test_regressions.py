"""Regression tests for bugs found in the code review."""
import json
from datetime import timedelta

from app.core.lab_model import utcnow
from app.schemas import ChangeOp
from conftest import run_full_workflow


def _reports_user_event(event_id: str, seconds_ago: int = 0) -> dict:
    t = (utcnow() - timedelta(seconds=seconds_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"eventVersion": "1.09", "eventID": event_id, "eventTime": t, "eventSource": "s3.amazonaws.com",
            "eventName": "GetObject", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.45",
            "recipientAccountId": "111122223333", "errorCode": "AccessDenied",
            "userIdentity": {"type": "IAMUser", "userName": "aegistwin-lab-reports-user", "accountId": "111122223333",
                             "arn": "arn:aws:iam::111122223333:user/aegistwin-lab-reports-user"},
            "requestParameters": {"bucketName": "aegistwin-lab-sensitive-data-fx01", "key": "documents/customer004.json"}}


def test_post_execution_activity_creates_one_follow_up_not_one_per_ingest(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    run_full_workflow(client, "excessive_s3_access")
    rt = get_runtime()
    ingest_records(rt, [_reports_user_event("late-1")], "fixture")
    ingest_records(rt, [_reports_user_event("late-2")], "fixture")
    # unrelated ingest re-runs detection over the same window
    client.post("/api/events/replay", json={"dataset": "normal"})
    titles = [i["title"] for i in client.get("/api/incidents").json()]
    assert sum(t.startswith("Follow-up") for t in titles) == 1, titles


def test_reset_cannot_widen_scope_beyond_preview(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    key = rt.environment(fresh=True).identity("lab-reports-user").access_keys[0].access_key_id
    rt.adapter.apply_changes([ChangeOp(op="set_access_key_status", target="lab-reports-user", access_key_id=key, status="Inactive")])
    p = client.post("/api/lab/reset/preview", json={"reactivate_keys": False}).json()
    assert p["already_baseline"] is True  # previewed: nothing to do (keys deliberately excluded)
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True,
                                            "reactivate_keys": True})
    env = rt.environment(fresh=True)
    # either rejected, or executed exactly what was previewed (key stays inactive)
    assert r.status_code != 200 or env.identity("lab-reports-user").access_keys[0].status == "Inactive"


def test_unexpected_adapter_error_does_not_leave_action_running(client, monkeypatch):
    from app.services.runtime import get_runtime

    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()

    def boom(*a, **k):
        raise RuntimeError("adapter crashed")
    monkeypatch.setattr(get_runtime().adapter, "apply_changes", boom)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 200 and r.json()["status"] == "FAILED" and "may have started" in r.json()["error"]
    inc = client.get(f"/api/incidents/{iid}").json()
    assert inc["actions"][-1]["execution_status"] == "FAILED"
    assert inc["status"] == "FAILED"


def test_expired_approval_status_is_persisted(client):
    from app.core.lab_model import utcnow
    from app.database import session_scope
    from app.models import ActionRow

    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    rec = client.post(f"/api/incidents/{iid}/simulate").json()["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": "t", "acknowledge": True}).json()
    with session_scope() as db:
        db.get(ActionRow, ap["id"]).approval_expires_at = utcnow() - timedelta(seconds=1)
    r = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert r.status_code == 403
    action = client.get(f"/api/incidents/{iid}").json()["actions"][-1]
    assert action["approval_status"] == "EXPIRED" and action["execution_status"] == "PENDING"


def test_sqs_consumer_stop_does_not_release_other_workers_lock():
    from app.adapters.aws_events import SqsConsumer

    a = SqsConsumer(None, "q", "1", lambda r: None, lambda m, r: None, {}, wait_seconds=0)
    b = SqsConsumer(None, "q", "1", lambda r: None, lambda m, r: None, {}, wait_seconds=0)
    a.poll_once = lambda: 0  # never touches AWS
    assert a.start() is True
    try:
        assert b.start() is False
        b.stop()  # b never started; must not free a's lock
        c = SqsConsumer(None, "q", "1", lambda r: None, lambda m, r: None, {}, wait_seconds=0)
        assert c.start() is False, "a second worker could start while the first is still running"
    finally:
        a.stop()


def test_report_uses_executed_action_and_inapplicable_disruption_is_na(client):
    out = run_full_workflow(client, "abnormal_data_collection")
    iid = out["incident_id"]
    rep = client.get(f"/api/incidents/{iid}/report").json()
    assert rep["remediation_result"]["status"] == "SUCCEEDED"
    restore = next(s for s in rep["strategies_compared"] if not s["applicable"])
    assert restore["disruption"] is None
    html = client.get(f"/api/incidents/{iid}/report?format=html").text
    assert "Restore approved policy" in html


def test_twin_actual_view_available_before_verification(client):
    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    r = client.get(f"/api/twin?incident_id={iid}&view=actual").json()
    assert r["view"] == "actual_current"


def test_reset_restores_drifted_trust_policy(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    env = rt.adapter._load()
    env.identity("lab-analytics-role").trust_policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:user/aegistwin-lab-reports-user"}, "Action": "sts:AssumeRole"}]}
    rt.adapter._save(env)
    p = client.post("/api/lab/reset/preview", json={}).json()
    assert not p["already_baseline"]
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["baseline_verified"] is True
    baseline = json.loads((rt.settings.fixture_dir / "baseline.json").read_text())["environment"]
    want = next(i for i in baseline["identities"] if i["id"] == "lab-analytics-role")["trust_policy"]
    assert rt.environment(fresh=True).identity("lab-analytics-role").trust_policy == want


def test_s3_targeted_deny_covers_whole_bucket(fixture_env):
    from datetime import datetime, timezone

    from app.core.simulator import IncidentContext, run_simulation
    from helpers import scenario_env

    env, lab = fixture_env
    r = run_simulation(scenario_env(env, lab, 1), IncidentContext(1, "lab-reports-user", [], set(), datetime.now(timezone.utc)), lab)
    deny = next(s for s in r["strategies"] if s["strategy_id"] == "APPLY_TARGETED_DENY:lab-reports-user")
    resources = deny["ops"][0]["document"]["Statement"][0]["Resource"]
    assert resources == [f"{lab.arn('aegis-sensitive-data')}/*"], "deny must also cover objects added after analysis"


def test_metrics_event_activity_is_chronological(client):
    client.post("/api/events/replay", json={"dataset": "normal"})
    acts = client.get("/api/metrics").json()["event_activity"]
    assert acts and all("bucket" in a for a in acts)
    assert [a["bucket"] for a in acts] == sorted(a["bucket"] for a in acts)


def test_trust_policy_change_detected_and_safety_limited(fixture_env):
    import pytest

    from app.core.lab_model import approved_trust
    from app.core.safety import SafetyError, validate_ops
    from app.core.threat_intelligence import DetectionContext, detect, normalize

    env, lab = fixture_env
    bad = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}
    raw = {"eventID": "t1", "eventTime": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "iam.amazonaws.com",
           "eventName": "UpdateAssumeRolePolicy", "recipientAccountId": "111122223333",
           "userIdentity": {"type": "IAMUser", "userName": "someone", "arn": "arn:aws:iam::111122223333:user/someone"},
           "requestParameters": {"roleName": "aegistwin-lab-analytics-role", "policyDocument": json.dumps(bad)}}
    ev = normalize(raw, lab, utcnow(), "fixture")
    drafts, _ = detect([ev], DetectionContext(lab))
    assert drafts and drafts[0]["affected_identity"] == "lab-analytics-role" and "R03" in drafts[0]["rules"]
    tag = ("aegistwin", "lab")
    ok = ChangeOp(op="put_trust_policy", target="lab-analytics-role", document=approved_trust(lab, "lab-analytics-role"))
    assert validate_ops([ok], env, lab, "reset", tag)
    with pytest.raises(SafetyError):
        validate_ops([ChangeOp(op="put_trust_policy", target="lab-analytics-role", document=bad)], env, lab, "remediation", tag)


def test_aws_trust_policy_update_call():
    from botocore.stub import ANY, Stubber

    from app.adapters.aws_remediation import AwsLab
    from test_aws_adapters import FakeSession, client, settings

    iam = client("iam")
    with Stubber(iam) as st:
        st.add_response("update_assume_role_policy", {}, {"RoleName": "a-role", "PolicyDocument": ANY})
        res = AwsLab(settings(), session=FakeSession({"iam": iam})).apply_changes(
            [ChangeOp(op="put_trust_policy", target="lab-analytics-role", document={"Statement": []})], dry_run=False)
    assert res[0]["status"] == "applied"


def test_reset_preview_scope_mismatch_rejected(client):
    p = client.post("/api/lab/reset/preview", json={"reactivate_keys": False}).json()
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True,
                                            "reactivate_keys": True})
    assert r.status_code == 409 and r.json()["error"]["code"] == "preview_mismatch"
