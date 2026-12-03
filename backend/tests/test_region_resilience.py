"""Single-region lab support: global IAM events read from CloudTrail S3 log files, and configuration-drift detection."""
import gzip
import io
import json

from botocore.stub import Stubber

from app.adapters.aws_events import CloudTrailLogPoller
from app.schemas import ChangeOp
from test_aws_adapters import client

ACCT = "123456789012"


def _gz(records):
    return gzip.compress(json.dumps({"Records": records}).encode())


def test_log_poller_reads_only_global_events_and_resumes():
    from datetime import datetime, timezone

    from botocore.response import StreamingBody

    s3 = client("s3")
    handled = []
    fixed = lambda: datetime(2026, 12, 3, 10, tzinfo=timezone.utc)  # noqa: E731
    poller = CloudTrailLogPoller(s3, "trail-bkt", ACCT, ["us-east-1"], handled.extend, {}, now=fixed)
    today = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/03/"
    yesterday = f"AWSLogs/{ACCT}/CloudTrail/us-east-1/2026/12/02/"
    key = today + "f1.json.gz"
    body = _gz([{"eventSource": "iam.amazonaws.com", "eventID": "a", "eventName": "PutUserPolicy"},
                {"eventSource": "s3.amazonaws.com", "eventID": "b", "eventName": "GetObject"}])
    with Stubber(s3) as st:
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False}, {"Bucket": "trail-bkt", "Prefix": yesterday})
        st.add_response("list_objects_v2", {"Contents": [{"Key": key}], "IsTruncated": False}, {"Bucket": "trail-bkt", "Prefix": today})
        st.add_response("get_object", {"Body": StreamingBody(io.BytesIO(body), len(body))}, {"Bucket": "trail-bkt", "Key": key})
        assert poller.poll_once() == 1
        # second cycle resumes after the last processed file
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False}, {"Bucket": "trail-bkt", "Prefix": yesterday})
        st.add_response("list_objects_v2", {"Contents": [], "IsTruncated": False},
                        {"Bucket": "trail-bkt", "Prefix": today, "StartAfter": key})
        assert poller.poll_once() == 0
        st.assert_no_pending_responses()
    assert [r["eventID"] for r in handled] == ["a"]


def test_drift_check_raises_r03_once_and_is_idempotent(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    assert client.post("/api/monitoring/drift-check").json()["drift_findings"] == 0  # baseline: no drift
    sc = json.loads((rt.settings.fixture_dir / "scenario_3.json").read_text())
    rt.adapter.apply_changes([ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]])  # change WITHOUT any event
    r = client.post("/api/monitoring/drift-check").json()
    assert r["drift_findings"] == 1 and len(r["incidents_created"]) == 1
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert inc["affected_identity"] == "lab-reports-user" and "R03" in inc["evidence"]["rules"]
    assert any("configuration-drift" in e["description"] for e in inc["evidence"]["evidence"])
    again = client.post("/api/monitoring/drift-check").json()
    assert again["stored"] == 0 and again["incidents_created"] == []


def test_drift_covers_trust_and_bucket_policies(fixture_env):
    from app.services.drift import drift_records

    env, lab = fixture_env
    e = env.model_copy(deep=True)
    e.identity("lab-analytics-role").trust_policy = {"Statement": []}
    e.resource("aegis-report-assets").resource_policy = {"Statement": []}
    names = sorted(r["eventName"] for r in drift_records(e, lab))
    assert names == ["PutBucketPolicy", "UpdateAssumeRolePolicy"]
    assert drift_records(env, lab) == []


def test_drift_after_remediation_finds_nothing(client):
    from conftest import run_full_workflow

    run_full_workflow(client, "unauthorized_lambda_permission")
    assert client.post("/api/monitoring/drift-check").json()["drift_findings"] == 0  # containment policies are not drift


def test_expected_source_override(fixture_env):
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import DetectionContext, detect, normalize

    _, lab = fixture_env
    raw = {"eventID": "src1", "eventTime": (utcnow() - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "sourceIPAddress": "103.213.211.203",
           "recipientAccountId": "111122223333",
           "userIdentity": {"type": "IAMUser", "userName": "aegistwin-lab-reports-user", "arn": "arn:aws:iam::111122223333:user/x"}}
    ev = normalize(raw, lab, utcnow(), "live")
    assert detect([ev], DetectionContext(lab))[0]  # fixture office range -> flagged
    assert detect([dict(ev)], DetectionContext(lab, source_cidrs_override=["103.213.211.203/32"]))[0] == []


def test_aws_service_role_assumption_is_not_an_incident(fixture_env):
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import DetectionContext, detect, normalize

    _, lab = fixture_env
    t = utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")
    assume = {"eventID": "svc1", "eventTime": t, "eventSource": "sts.amazonaws.com", "eventName": "AssumeRole",
              "recipientAccountId": "111122223333", "sourceIPAddress": "lambda.amazonaws.com",
              "userIdentity": {"type": "AWSService", "invokedBy": "lambda.amazonaws.com"},
              "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/aegistwin-lab-lambda-role", "roleSessionName": "fn"},
              "responseElements": {"credentials": {"accessKeyId": "ASIASERVICESESSION1"}}}
    use = {"eventID": "svc2", "eventTime": t, "eventSource": "dynamodb.amazonaws.com", "eventName": "GetItem",
           "recipientAccountId": "111122223333", "sourceIPAddress": "lambda.amazonaws.com",
           "userIdentity": {"type": "AssumedRole", "accessKeyId": "ASIASERVICESESSION1", "arn": "arn:aws:sts::1:assumed-role/x/fn",
                            "sessionContext": {"sessionIssuer": {"userName": "aegistwin-lab-lambda-role"}}},
           "requestParameters": {"tableName": "aegistwin-lab-customers"}}
    evs = [normalize(r, lab, utcnow(), "live") for r in (assume, use)]
    drafts, labels = detect(evs, DetectionContext(lab))
    assert drafts == [] and labels["svc1"] == "aws_service"


def test_oracle_passes_request_context():
    from botocore.stub import ANY, Stubber

    from app.adapters.aws_remediation import AwsLab
    from test_aws_adapters import FakeSession, client, settings

    iam = client("iam")
    cfg = settings()
    cfg.aws_region = "ap-southeast-2"
    with Stubber(iam) as st:
        st.add_response("simulate_principal_policy", {"EvaluationResults": [{"EvalActionName": "lambda:InvokeFunction", "EvalDecision": "allowed"}]},
                        {"PolicySourceArn": "arn:aws:iam::123456789012:user/r-user", "ActionNames": ["lambda:InvokeFunction"], "ResourceArns": ["arn:aws:lambda:ap-southeast-2:123456789012:function:doc-fn"],
                         "ContextEntries": [{"ContextKeyName": "aws:RequestedRegion", "ContextKeyValues": ["ap-southeast-2"],
                                             "ContextKeyType": "string"},
                                            {"ContextKeyName": "aws:SecureTransport", "ContextKeyValues": ["true"],
                                             "ContextKeyType": "boolean"}]})
        out = AwsLab(cfg, session=FakeSession({"iam": iam})).oracle_check(
            [{"principal_arn": "arn:aws:iam::123456789012:user/r-user", "action": "lambda:InvokeFunction", "resource_arn": "arn:aws:lambda:ap-southeast-2:123456789012:function:doc-fn", "aegis": "ALLOW"}])
    assert out["agreement"] == 1.0
    _ = ANY


def test_processing_latency_ignores_later_evidence(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    client.post("/api/scenarios/unauthorized_lambda_permission/run")
    m1 = client.get("/api/metrics").json()["avg_processing_latency_ms"]
    client.post("/api/monitoring/drift-check")  # adds later evidence to the same open incident
    m2 = client.get("/api/metrics").json()["avg_processing_latency_ms"]
    assert m1 is not None and m1 >= 0 and m2 == m1
    _ = rt


def test_scp_denials_from_simulator_are_modelled(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app
    from fakes import RecordingAwsLikeAdapter

    class OrgDenyAdapter(RecordingAwsLikeAdapter):
        def oracle_check(self, items):
            return {"available": True, "agreement": 0.0,
                    "results": [{**it, "aws": "DENY", "agree": False, "allowed_by_org": False} for it in items]}

    settings.mode = "aws"
    adapter = OrgDenyAdapter(settings)
    sc = json.loads((settings.fixture_dir / "scenario_3.json").read_text())
    super(RecordingAwsLikeAdapter, adapter).apply_changes([ChangeOp(**adapter.lab.render(o)) for o in sc["setup_operations"]])
    with TestClient(create_app(settings, adapter=adapter), headers={"X-AegisTwin-Client": "tests"}) as c:
        from app.services.runtime import get_runtime
        from app.services.scenario_service import replay

        iid = replay(get_runtime(), "scenario_3")["incidents_created"][0]
        a = c.post(f"/api/incidents/{iid}/analyze").json()
        inc = c.get(f"/api/incidents/{iid}").json()
        assert inc["analysis"]["oracle"]["scp_adjusted"]  # guardrail learned from AWS
        assert a["analysis"]["reachable_critical"] == [] or inc["analysis"]["attack"]["reachable_critical"] == []
        env = c.get("/api/environment").json()["environment"]
        assert env["scps"][0]["name"] == "scp:observed-via-iam-policy-simulator"


def _iam_event(event_id, when, event_name, policy="aegistwin-scenario-lambda-invoke", read_only=False):
    rec = {"eventID": event_id, "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "iam.amazonaws.com",
           "eventName": event_name, "recipientAccountId": "111122223333", "sourceIPAddress": "10.20.0.15", "readOnly": read_only,
           "userIdentity": {"type": "IAMUser", "userName": "aegistwin-lab-operator", "arn": "arn:aws:iam::111122223333:user/aegistwin-lab-operator"},
           "requestParameters": {"userName": "aegistwin-lab-reports-user", "policyName": policy}}
    if event_name == "PutUserPolicy":
        rec["requestParameters"]["policyDocument"] = json.dumps({"Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction", "Resource": "*"}]})
    return rec


def test_late_authorized_events_do_not_open_follow_ups_and_get_latest_label(client):
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime
    from conftest import run_full_workflow

    out = run_full_workflow(client, "unauthorized_lambda_permission")
    iid, aid = out["incident_id"], out["approval"]["id"]
    prev = client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "preview_only": True}).json()
    client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "operation_token": prev["operation_token"],
                                                       "approved_by": "t", "acknowledge": True})
    # CloudTrail records of the rollback (PutUserPolicy) arrive late, plus an operator read and a read-only noise event
    now = utcnow()
    r = ingest_records(get_runtime(), [_iam_event("late-rb", now - timedelta(seconds=2), "PutUserPolicy"),
                                       _iam_event("op-read", now - timedelta(seconds=1), "GetUserPolicy", read_only=True)], "live")
    assert r["operator_reads_skipped"] == 1
    titles = [i["title"] for i in client.get("/api/incidents").json()]
    assert not any(t.startswith("Follow-up") for t in titles), titles
    labels = {e["event_id"]: e.get("classification") for e in client.get("/api/events?limit=500").json()["items"]}
    assert labels["late-rb"] == "controlled_rollback"


def test_auto_expected_networks_learned_from_operator(client):
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.services.incident_service import expected_networks, ingest_records
    from app.services.runtime import get_runtime

    rt = get_runtime()
    rt.settings.expected_source_cidrs = ["auto"]
    now = utcnow()
    op = _iam_event("op-net", now - timedelta(seconds=30), "GetUserPolicy", read_only=True)
    op["sourceIPAddress"] = "1.2.3.4"  # operator public address
    ingest_records(rt, [op], "live")
    assert "1.2.3.4/32" in expected_networks(rt)
    user = {"eventID": "user-1", "eventTime": (now - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "eventSource": "sts.amazonaws.com", "eventName": "GetCallerIdentity", "sourceIPAddress": "1.2.3.4",
            "recipientAccountId": "111122223333",
            "userIdentity": {"type": "IAMUser", "userName": "aegistwin-lab-reports-user", "arn": "arn:aws:iam::111122223333:user/x"}}
    ingest_records(rt, [user], "live")
    src_evidence = [e for i in client.get("/api/incidents").json() for e in client.get(f"/api/incidents/{i['id']}").json()["evidence"]["evidence"]
                    if "unexpected_source" in e.get("indicators", [])]
    assert src_evidence == []  # call from the learned operator network is expected
    rt.learned_networks.clear(); rt.learned_networks_loaded = False
    assert "1.2.3.4/32" in expected_networks(rt)  # persisted across restarts


def test_fresh_database_skips_pre_start_history(client):
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.services.event_listener import _since_start
    from app.services.runtime import get_runtime

    rt = get_runtime()
    rt.monitor_not_before = utcnow()
    old = {"eventTime": (utcnow() - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    new = {"eventTime": (utcnow() + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    assert _since_start(rt, [old, new]) == [new]
    rt.monitor_not_before = None
    assert _since_start(rt, [old, new]) == [old, new]
