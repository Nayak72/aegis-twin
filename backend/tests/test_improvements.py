"""Tests for the architecture improvements: richer IAM model, source/IOC intelligence, analyst feedback,
precautionary session revocation, API guard and measured pipeline latency."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.lab_model import utcnow
from app.core.permissions import ALLOW, DENY, IMPLICIT_DENY, UNKNOWN, authorize, principal_for
from app.core.twin import build_graph
from app.schemas import Policy
from helpers import scenario_env, session

OBJ = "documents/customer001.json"


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


# ------------------------------------------------------------------ IAM model
def test_permission_boundary_limits_identity_allow(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    assert "CAN_READ" in edge_types(build_graph(e), "lab-reports-user", "aegis-sensitive-data")
    e.identity("lab-reports-user").permissions_boundary = Policy(name="b", kind="managed", document={"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{lab.arn('aegis-report-assets')}/*"}]})
    g = build_graph(e)
    assert not edge_types(g, "lab-reports-user", "aegis-sensitive-data")  # boundary blocks the excessive grant
    assert "CAN_READ" in edge_types(g, "lab-reports-user", "aegis-report-assets")


def test_bucket_policy_grant_creates_edge_and_restore_is_partial(fixture_env):
    from app.core.simulator import IncidentContext, run_simulation

    env, lab = fixture_env
    e = env.model_copy(deep=True)
    bucket = e.resource("aegis-sensitive-data")
    bucket.resource_policy["Statement"].append({"Sid": "LeakyGrant", "Effect": "Allow",
                                                "Principal": {"AWS": e.identity("lab-reports-user").arn},
                                                "Action": "s3:GetObject", "Resource": f"{bucket.arn}/*"})
    g = build_graph(e)
    edge = next(d for _, t, d in g.edges("lab-reports-user", data=True) if t == "aegis-sensitive-data")
    assert any("bucket-policy:aegis-sensitive-data#LeakyGrant" in s for s in edge["statements"])
    r = run_simulation(e, IncidentContext(1, "lab-reports-user", [], set(), utcnow()), lab)
    by = {s["strategy_id"]: s for s in r["strategies"]}
    # identity-side restore cannot remove a bucket-policy grant; an explicit identity Deny still wins
    assert by["RESTORE_APPROVED_POLICY:lab-reports-user"]["applicable"] is False
    assert by["APPLY_TARGETED_DENY:lab-reports-user"]["critical_after"] == []


def test_bucket_policy_explicit_deny_wins(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    bucket = e.resource("aegis-sensitive-data")
    bucket.resource_policy["Statement"].append({"Sid": "DenyReports", "Effect": "Deny", "Principal": {"AWS": e.identity("lab-reports-user").arn},
                                                "Action": "s3:*", "Resource": f"{bucket.arn}/*"})
    assert not edge_types(build_graph(e), "lab-reports-user", "aegis-sensitive-data")


def test_secure_transport_condition(fixture_env):
    env, lab = fixture_env
    lam = env.identity("lab-lambda-role")
    bucket = env.resource("aegis-sensitive-data")
    arn = f"{bucket.arn}/{OBJ}"
    assert authorize(principal_for(lam), "s3:GetObject", arn, bucket.resource_policy, account_id=env.account_id).result == ALLOW
    insecure = principal_for(lam, {"secure_transport": False})
    assert authorize(insecure, "s3:GetObject", arn, bucket.resource_policy, account_id=env.account_id).result == DENY


def test_bucket_grant_to_role_applies_to_its_sessions(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    bucket = e.resource("aegis-sensitive-data")
    bucket.resource_policy["Statement"].append({"Sid": "AnalyticsRead", "Effect": "Allow",
                                                "Principal": {"AWS": e.identity("lab-analytics-role").arn},
                                                "Action": "s3:GetObject", "Resource": f"{bucket.arn}/*"})
    g = build_graph(e, [session()])
    assert "CAN_READ" in edge_types(g, "session:sess1", "aegis-sensitive-data")


def test_not_principal_is_unknown(fixture_env):
    env, _ = fixture_env
    bucket = env.resource("aegis-sensitive-data")
    doc = {"Statement": [{"Effect": "Allow", "NotPrincipal": {"AWS": "arn:aws:iam::111122223333:user/x"}, "Action": "s3:GetObject",
                          "Resource": f"{bucket.arn}/*"}]}
    p = principal_for(env.identity("lab-reports-user"))
    assert authorize(p, "s3:GetObject", f"{bucket.arn}/{OBJ}", doc, account_id=env.account_id).result == UNKNOWN
    assert authorize(p, "s3:GetObject", f"{bucket.arn}/{OBJ}", None).result == IMPLICIT_DENY


def test_service_principal_grants_ignored_for_iam_users(fixture_env):
    env, _ = fixture_env
    fn = env.resource("aegis-document-service")
    doc = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "events.amazonaws.com"}, "Action": "lambda:InvokeFunction",
                          "Resource": fn.arn}]}
    p = principal_for(env.identity("lab-reports-user"))
    assert authorize(p, "lambda:InvokeFunction", fn.arn, doc, account_id=env.account_id).result == IMPLICIT_DENY


# ------------------------------------------------------------------ threat intelligence
def _get_report_from(ip, event_id):
    t = (utcnow() - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"eventVersion": "1.09", "eventID": event_id, "eventTime": t, "eventSource": "s3.amazonaws.com", "eventName": "GetObject",
            "awsRegion": "us-east-1", "sourceIPAddress": ip, "recipientAccountId": "111122223333", "userAgent": "aws-cli/2",
            "userIdentity": {"type": "IAMUser", "userName": "aegistwin-lab-reports-user", "accountId": "111122223333",
                             "arn": "arn:aws:iam::111122223333:user/aegistwin-lab-reports-user"},
            "requestParameters": {"bucketName": "aegistwin-lab-report-assets-fx01", "key": "reports/report-2026-01.csv"}}


def test_expected_operation_from_new_network_is_low_severity(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    r = ingest_records(get_runtime(), [_get_report_from("192.0.2.77", "src-1")], "fixture")
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert inc["severity"] == "Low"
    assert "unexpected_source" in inc["evidence"]["indicators"]
    assert inc["evidence"]["classification"].startswith("Valid credential used from an unexpected network")
    assert "T1078.004" in [m["id"] for m in inc["mitre"]]


def test_ioc_match_adds_known_bad_evidence(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    r = ingest_records(get_runtime(), [_get_report_from("198.51.100.9", "ioc-1")], "fixture")
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert "ioc_match" in inc["evidence"]["indicators"] and inc["severity"] == "Medium"
    assert "known-bad" in inc["evidence"]["classification"]


def test_scenarios_flag_attacker_infrastructure(client):
    iid = client.post("/api/scenarios/unauthorized_lambda_permission/run").json()["incidents_created"][0]
    ev = client.get(f"/api/incidents/{iid}").json()["evidence"]
    assert {"ioc_match", "unexpected_source"} <= set(ev["indicators"])
    assert ev["scenario_id"] == "unauthorized_lambda_permission"  # scenario pattern still wins over indicator class


def test_analyst_feedback_suggestions_and_precision(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    iid = ingest_records(get_runtime(), [_get_report_from("192.0.2.80", "fb-1")], "fixture")["incidents_created"][0]
    r = client.post(f"/api/incidents/{iid}/feedback", json={"disposition": "benign_true_positive", "analyst": "a", "notes": "new office"})
    assert r.status_code == 200
    sug = client.get("/api/threat-rules/suggestions").json()
    assert {"identity": "lab-reports-user", "add_expected_source_cidr": "192.0.2.80/32"}.items() <= sug["expected_source_candidates"][0].items()
    m = client.get("/api/metrics").json()["analyst_feedback"]
    assert m["reviewed"] == 1 and m["precision"] == 1.0
    bad = client.post(f"/api/incidents/{iid}/feedback", json={"disposition": "maybe", "analyst": "a"})
    assert bad.status_code == 422


def test_processing_latency_is_measured(client):
    client.post("/api/scenarios/excessive_s3_access/run")
    m = client.get("/api/metrics").json()
    assert m["avg_processing_latency_ms"] is not None and m["avg_processing_latency_ms"] >= 0
    assert "fixture" in m["delivery_delay_seconds"]


# ------------------------------------------------------------------ simulator
def test_precautionary_session_revocation_without_observed_session(fixture_env):
    from app.core.simulator import IncidentContext, run_simulation

    env, lab = fixture_env
    r = run_simulation(scenario_env(env, lab, 2), IncidentContext(1, "lab-reports-user", [], set(), datetime.now(timezone.utc)), lab)
    by = {s["strategy_id"]: s for s in r["strategies"]}
    assert "possible unobserved" in by["APPLY_TARGETED_DENY:revoke-sessions"]["title"]
    assert "precautionary" in by["COMBINED:caller+revoke-sessions"]["title"]
    restore = by["RESTORE_APPROVED_POLICY:lab-reports-user"]
    assert restore["recommended"] and any("can assume lab-analytics-role" in w for w in restore["safety_warnings"])


# ------------------------------------------------------------------ API guard
def test_state_changing_call_requires_client_header(settings):
    from app.main import create_app

    with TestClient(create_app(settings)) as c:
        assert c.get("/api/incidents").status_code == 200
        r = c.post("/api/events/replay", json={"dataset": "normal"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "client_header_required"


def test_optional_api_token(settings):
    from app.main import create_app

    settings.api_token = "s3cret-lab-token"
    with TestClient(create_app(settings), headers={"X-AegisTwin-Client": "tests"}) as c:
        assert c.get("/api/health").status_code == 200
        assert c.get("/api/status").status_code == 401
        assert c.get("/api/status", headers={"Authorization": "Bearer s3cret-lab-token"}).status_code == 200
