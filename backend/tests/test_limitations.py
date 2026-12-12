"""Tests for the remaining-limitations work: condition keys / ABAC, session policies, SCPs, boundary vs resource grants,
bucket-policy remediation and reset, bucket-policy detection, observed-usage impact, rate-threshold suggestions,
monitoring health and the IAM policy-simulator oracle."""
from datetime import datetime, timedelta, timezone

import pytest

from app.core.changes import environment_revision
from app.core.lab_model import approved_resource_policy, utcnow
from app.core.permissions import ALLOW, DENY, IMPLICIT_DENY, UNKNOWN, _condition_state, authorize, evaluate, principal_for
from app.core.twin import build_graph
from app.schemas import ChangeOp, Policy, RoleSession
from helpers import scenario_env

NOW = datetime.now(timezone.utc)


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


# ------------------------------------------------------------------ condition engine
@pytest.mark.parametrize("cond, ctx, want", [
    ({"StringEquals": {"aws:PrincipalTag/team": "reports"}}, {"principal_tags": {"team": "reports"}}, "true"),
    ({"StringEquals": {"aws:PrincipalTag/team": "reports"}}, {"principal_tags": {"team": "docs"}}, "false"),
    ({"StringEquals": {"aws:PrincipalTag/team": "reports"}}, {"principal_tags": {}}, "false"),          # missing key
    ({"StringNotEquals": {"aws:PrincipalTag/team": "reports"}}, {"principal_tags": {}}, "true"),       # negated + missing
    ({"StringEqualsIfExists": {"aws:PrincipalTag/team": "x"}}, {"principal_tags": {}}, "true"),        # IfExists
    ({"Null": {"aws:PrincipalTag/team": "true"}}, {"principal_tags": {}}, "true"),
    ({"StringLike": {"aws:PrincipalArn": "arn:aws:iam::*:user/aeg*"}}, {"principal_arn": "arn:aws:iam::1:user/aegis"}, "true"),
    ({"StringEquals": {"aws:RequestedRegion": "us-east-1"}}, {"region": "us-east-1"}, "true"),
    ({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, {}, "unknown"),                                   # attacker-controlled
    ({"StringEquals": {"aws:SourceIp": "10.0.0.1"}}, {}, "unknown"),
    ({"ForAnyValue:StringEquals": {"aws:TagKeys": "a"}}, {}, "unknown"),                              # set operator
    ({"Bool": {"aws:SecureTransport": "false"}}, {}, "false"),
])
def test_condition_engine(cond, ctx, want):
    assert _condition_state(cond, ctx) == want


def test_abac_resource_tag_condition(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    e.identity("lab-reports-user").policies.append(Policy(name="abac", document={"Statement": [
        {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*",
         "Condition": {"StringEquals": {"aws:ResourceTag/aegistwin": "${aws:PrincipalTag/aegistwin}"}}}]}))
    # policy variable resolved from the principal's tags: both carry aegistwin=lab -> allowed
    assert "CAN_READ" in edge_types(build_graph(e), "lab-reports-user", "aegis-customers")
    e.identity("lab-reports-user").tags["aegistwin"] = "other"
    assert not edge_types(build_graph(e), "lab-reports-user", "aegis-customers")
    del e.identity("lab-reports-user").tags["aegistwin"]  # missing variable -> never matches
    assert not edge_types(build_graph(e), "lab-reports-user", "aegis-customers")


@pytest.mark.parametrize("resource, ctx, want", [
    ("arn:aws:s3:::b/home/${aws:username}/*", {"username": "alice"}, ALLOW),
    ("arn:aws:s3:::b/home/${aws:username}/*", {"username": "bob"}, IMPLICIT_DENY),
    ("arn:aws:s3:::b/home/${aws:username}/*", {}, UNKNOWN),                       # key cannot be resolved
    ("arn:aws:s3:::b/home/${aws:PrincipalTag/team}/*", {"principal_tags": {}}, IMPLICIT_DENY),  # missing -> no match
    ("arn:aws:s3:::b/home/${aws:SourceIp}/*", {"username": "alice"}, UNKNOWN),    # attacker-controlled
    ("arn:aws:s3:::b/literal${*}", {}, IMPLICIT_DENY),                             # ${*} is a literal '*'
])
def test_policy_variables_in_resources(resource, ctx, want):
    p = Policy(name="v", document={"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}]})
    assert evaluate([p], "s3:GetObject", "arn:aws:s3:::b/home/alice/doc.txt", ctx).result == want


# ------------------------------------------------------------------ session policies, SCPs, boundaries
def test_session_policy_limits_known_session(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 2)
    s = RoleSession(id="s1", role_id="lab-analytics-role", issued_to="lab-reports-user", issued_at=NOW - timedelta(minutes=5),
                    session_name="reports-session",
                    session_policy={"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})
    assert not edge_types(build_graph(e, [s], NOW), "session:s1", "aegis-customers")
    s.session_policy = None
    assert "CAN_READ" in edge_types(build_graph(e, [s], NOW), "session:s1", "aegis-customers")


def test_scp_guardrails(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    e.scps = [Policy(name="scp:deny-s3", kind="managed", document={"Statement": [
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:GetObject", "Resource": f"{lab.arn('aegis-sensitive-data')}/*"}]})]
    assert not edge_types(build_graph(e), "lab-reports-user", "aegis-sensitive-data")
    e.scps = [Policy(name="scp:only-dynamodb", kind="managed", document={"Statement": [
        {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"}]})]
    assert not edge_types(build_graph(e), "lab-reports-user", "aegis-sensitive-data")  # SCP does not allow -> implicit deny


def test_same_level_scp_allow_and_separate_deny_are_combined(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    e.scps = [Policy(name="scp:allow-all", document={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}),
              Policy(name="scp:deny-unrelated", document={"Statement": [{"Effect": "Deny", "Action": "dynamodb:GetItem", "Resource": "*"}]})]
    assert "CAN_READ" in edge_types(build_graph(e), "lab-reports-user", "aegis-sensitive-data")
    principal = principal_for(e.identity("lab-reports-user"), env=e)
    assert authorize(principal, "dynamodb:GetItem", lab.arn("aegis-customers"), account_id=e.account_id).result == DENY


def test_role_arn_grant_limited_by_boundary_for_sessions_but_session_arn_grant_is_not(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    role = e.identity("lab-analytics-role")
    role.permissions_boundary = Policy(name="b", kind="managed", document={"Statement": [
        {"Effect": "Allow", "Action": "dynamodb:*", "Resource": "*"}]})
    bucket = e.resource("aegis-sensitive-data")
    sess = RoleSession(id="s1", role_id="lab-analytics-role", issued_to="lab-reports-user", issued_at=NOW, session_name="rs")
    p = principal_for(role, {"token_issue_time": NOW}, env=e, session=sess)
    obj = f"{bucket.arn}/documents/customer001.json"
    grant = lambda who: {"Statement": [{"Sid": "G", "Effect": "Allow", "Principal": {"AWS": who}, "Action": "s3:GetObject",  # noqa: E731
                                       "Resource": f"{bucket.arn}/*"}]}
    assert authorize(p, "s3:GetObject", obj, grant(role.arn), account_id=e.account_id).result == IMPLICIT_DENY
    assert authorize(p, "s3:GetObject", obj, grant(p.session_arn), account_id=e.account_id).result == ALLOW


def test_trust_policy_condition_uses_caller_context(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 2)
    e.identity("lab-analytics-role").trust_policy["Statement"][0]["Condition"] = {"StringEquals": {"aws:PrincipalTag/team": "analytics"}}
    assert not edge_types(build_graph(e), "lab-reports-user", "lab-analytics-role")
    e.identity("lab-reports-user").tags["team"] = "analytics"
    assert "CAN_ASSUME" in edge_types(build_graph(e), "lab-reports-user", "lab-analytics-role")


# ------------------------------------------------------------------ bucket-policy remediation, reset, detection
def _leaky(env):
    e = env.model_copy(deep=True)
    b = e.resource("aegis-sensitive-data")
    b.resource_policy["Statement"].append({"Sid": "Leak", "Effect": "Allow", "Principal": {"AWS": e.identity("lab-reports-user").arn},
                                           "Action": "s3:GetObject", "Resource": f"{b.arn}/*"})
    return e


def test_bucket_policy_restore_strategy_contains(fixture_env):
    from app.core.simulator import IncidentContext, run_simulation

    env, lab = fixture_env
    r = run_simulation(_leaky(env), IncidentContext(1, "lab-reports-user", [], set(), utcnow()), lab)
    by = {s["strategy_id"]: s for s in r["strategies"]}
    s = by["RESTORE_APPROVED_RESOURCE_POLICY:aegis-sensitive-data"]
    assert s["complete_containment"] and s["disruption"] == 0
    assert s["ops"][0]["document"] == approved_resource_policy(lab, "aegis-sensitive-data")


def test_bucket_policy_safety(fixture_env):
    from app.core.safety import SafetyError, validate_ops

    env, lab = fixture_env
    tag = ("aegistwin", "lab")
    ok = ChangeOp(op="put_resource_policy", target="aegis-sensitive-data", document=approved_resource_policy(lab, "aegis-sensitive-data"))
    assert validate_ops([ok], env, lab, "remediation", tag)
    for bad in [ChangeOp(op="put_resource_policy", target="aegis-cloudtrail-logs", document={"Statement": []}),
                ChangeOp(op="put_resource_policy", target="aegis-sensitive-data", document={"Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*"}]})]:
        with pytest.raises(SafetyError):
            validate_ops([bad], env, lab, "remediation", tag)


def test_reset_restores_bucket_policy(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    rt.adapter._save(_leaky(rt.adapter._load()))
    p = client.post("/api/lab/reset/preview", json={}).json()
    assert any(o["op"] == "put_resource_policy" for o in p["operations"])
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["baseline_verified"] is True
    assert rt.environment(fresh=True).resource("aegis-sensitive-data").resource_policy == approved_resource_policy(rt.lab, "aegis-sensitive-data")


def test_aws_put_bucket_policy_call():
    from botocore.stub import ANY, Stubber

    from app.adapters.aws_remediation import AwsLab
    from test_aws_adapters import FakeSession, client, settings

    s3 = client("s3")
    with Stubber(s3) as st:
        st.add_response("put_bucket_policy", {}, {"Bucket": "sens-bkt", "Policy": ANY})
        res = AwsLab(settings(), session=FakeSession({"s3": s3})).apply_changes(
            [ChangeOp(op="put_resource_policy", target="aegis-sensitive-data", document={"Statement": []})], dry_run=False)
    assert res[0]["status"] == "applied"


def test_bucket_policy_change_detected(fixture_env):
    import json as _json

    from app.core.threat_intelligence import DetectionContext, detect, normalize

    env, lab = fixture_env
    leaky = _leaky(env).resource("aegis-sensitive-data").resource_policy
    raw = {"eventID": "bp1", "eventTime": utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": "s3.amazonaws.com",
           "eventName": "PutBucketPolicy", "recipientAccountId": "111122223333", "sourceIPAddress": "10.20.0.15",
           "userIdentity": {"type": "IAMUser", "userName": "someone", "arn": "arn:aws:iam::111122223333:user/someone"},
           "requestParameters": {"bucketName": "aegistwin-lab-sensitive-data-fx01", "bucketPolicy": leaky}}
    drafts, _ = detect([normalize(raw, lab, utcnow(), "fixture")], DetectionContext(lab))
    d = next(x for x in drafts if x["affected_identity"] == "lab-reports-user")
    assert "R03" in d["rules"] and "policy_deviation_grant" in d["indicators"]
    _ = _json


# ------------------------------------------------------------------ observed usage and rate thresholds
def test_observed_usage_reported_per_strategy(client):
    client.post("/api/events/replay", json={"dataset": "normal"})
    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    client.post(f"/api/incidents/{iid}/analyze")
    sims = {s["result"]["strategy_id"]: s["result"] for s in client.post(f"/api/incidents/{iid}/simulate").json()["strategies"]}
    key = sims["DISABLE_LAB_ACCESS_KEY:lab-reports-user"]["observed_usage"]
    assert key["checked"] > 0 and any("lab-reports-user s3:GetObject" in b for b in key["broken"])
    assert sims["RESTORE_APPROVED_POLICY:lab-reports-user"]["observed_usage"]["broken"] == []


def test_rate_threshold_suggestions(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime
    from app.services.scenario_service import render_dataset

    rt = get_runtime()
    t = next(r for r in render_dataset(rt, "normal")[0] if r["eventName"] == "Invoke")
    base = utcnow() - timedelta(hours=2)
    recs = []
    for i in range(24):  # one legitimate call every 5 minutes -> peak 1 per 60 s
        r = dict(t, eventID=f"hist-{i}", eventTime=(base + timedelta(minutes=5 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        recs.append(r)
    ingest_records(rt, recs, "fixture")
    sug = {s["identity"]: s for s in client.get("/api/threat-rules/suggestions").json()["rate_thresholds"]}
    doc = sug["lab-document-user"]
    assert doc["observed_peak_per_window"] == 1 and doc["suggested_limit"] == 2 and "tightening" in doc["advice"]
    assert "insufficient" in sug["lab-reports-user"]["advice"]


# ------------------------------------------------------------------ monitoring health and oracle
def test_fixture_monitoring_and_oracle_are_explicitly_unavailable(client):
    assert client.get("/api/monitoring/health").json()["mode"] == "fixture"
    iid = client.post("/api/scenarios/excessive_s3_access/run").json()["incidents_created"][0]
    a = client.post(f"/api/incidents/{iid}/analyze").json()
    inc = client.get(f"/api/incidents/{iid}").json()
    assert inc["analysis"]["oracle"]["available"] is False
    assert a["analysis"]["reachable_critical"]


def test_aws_oracle_and_monitoring_health():
    from botocore.stub import Stubber

    from app.adapters.aws_remediation import AwsLab
    from test_aws_adapters import FakeSession, client, settings

    iam, ct, ev, sqs = client("iam"), client("cloudtrail"), client("events"), client("sqs")
    cfg = settings()
    cfg.cloudtrail_name, cfg.eventbridge_rules = "trail", ["rule-a"]
    lab = AwsLab(cfg, session=FakeSession({"iam": iam, "cloudtrail": ct, "events": ev, "sqs": sqs}))
    with Stubber(iam) as si:
        si.add_response("simulate_principal_policy", {"EvaluationResults": [{"EvalActionName": "s3:GetObject", "EvalDecision": "allowed"}]})
        si.add_response("simulate_principal_policy", {"EvaluationResults": [{"EvalActionName": "s3:GetObject", "EvalDecision": "implicitDeny"}]})
        out = lab.oracle_check([{"principal_arn": "arn:aws:iam::123456789012:user/r-user", "action": "s3:GetObject", "resource_arn": "a", "aegis": ALLOW},
                                {"principal_arn": "arn:aws:iam::123456789012:user/r-user", "action": "s3:GetObject", "resource_arn": "b", "aegis": ALLOW}])
    assert [r["agree"] for r in out["results"]] == [True, False] and out["agreement"] == 0.5
    with Stubber(ct) as sc, Stubber(ev) as se, Stubber(sqs) as sq:
        sc.add_response("get_trail_status", {"IsLogging": True})
        se.add_response("describe_rule", {"Name": "rule-a", "State": "ENABLED"})
        sq.add_response("get_queue_attributes", {"Attributes": {"ApproximateNumberOfMessages": "3"}})
        health = lab.monitoring_health()
    assert [c["status"] for c in health["checks"]] == ["PASS", "PASS", "PASS"]


def test_role_last_used_does_not_change_revision(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.identity("lab-analytics-role").last_used = NOW
    assert environment_revision(e) == environment_revision(env)


def test_identity_policy_still_needs_explicit_allow():
    p = Policy(name="x", document={"Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "*"}]})
    assert evaluate([p], "s3:GetObject", "arn:aws:s3:::b/k").result == IMPLICIT_DENY
    assert evaluate([p], "s3:ListBucket", "arn:aws:s3:::b", {"principal_tags": {}}).result == ALLOW
    assert DENY != UNKNOWN


def test_usage_keeps_in_profile_operations_inside_burst_windows(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime
    from app.services.scenario_service import render_dataset

    rt = get_runtime()
    normal, _ = render_dataset(rt, "normal")
    attack, _ = render_dataset(rt, "scenario_1")
    ingest_records(rt, normal + attack, "fixture")  # overlapping -> the reports user's window exceeds its normal rate
    iid = client.get("/api/incidents").json()[0]["id"]
    client.post(f"/api/incidents/{iid}/analyze")
    rt.adapter.apply_changes([ChangeOp(**rt.lab.render(o)) for o in __import__("json").loads(
        (rt.settings.fixture_dir / "scenario_1.json").read_text())["setup_operations"]])
    client.post(f"/api/incidents/{iid}/analyze")
    sims = {s["result"]["strategy_id"]: s["result"] for s in client.post(f"/api/incidents/{iid}/simulate").json()["strategies"]}
    broken = sims["DISABLE_LAB_ACCESS_KEY:lab-reports-user"]["observed_usage"]["broken"]
    assert sum("reports/report-2026-0" in b for b in broken) == 3, broken
    assert not any("documents/" in b for b in broken)  # the suspicious sensitive reads are evidence, not usage
