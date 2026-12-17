"""Tests for GCP authorization semantics, source/IOC intelligence, analyst feedback,
API guardrails, and measured pipeline latency."""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient

from app.core.lab_model import utcnow
from app.core.permissions import ALLOW, DENY, UNKNOWN, authorize
from app.core.twin import build_graph
from app.schemas import DenyPolicy, DenyRule, IamBinding, IamCondition
from helpers import scenario_env, session


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


def _get_report_from(lab, ip: str, insert_id: str) -> dict:
    t = (utcnow() - timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "insertId": insert_id,
        "logName": f"projects/{lab.project_id}/logs/cloudaudit.googleapis.com%2Fdata_access",
        "timestamp": t,
        "resource": {"type": "gcs_bucket", "labels": {"project_id": lab.project_id, "bucket_name": lab.names["report-bucket"]}},
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.objects.get",
            "resourceName": f"projects/_/buckets/{lab.names['report-bucket']}/objects/reports/report-2026-01.csv",
            "authenticationInfo": {"principalEmail": lab.sa_email("reports")},
            "authorizationInfo": [{"permission": "storage.objects.get", "granted": True}],
            "requestMetadata": {"callerIp": ip},
            "status": {"code": 0},
        },
    }


def test_cloud_storage_requires_ubla_or_flags_unknown(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    b = e.resource("report-bucket")
    assert authorize(e, "reports", "storage.objects.get", "report-bucket").decision == ALLOW
    b.uniform_bucket_level_access = False
    assert authorize(e, "reports", "storage.objects.get", "report-bucket").decision == UNKNOWN


def test_deny_policy_overrides_resource_grant(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == ALLOW
    e.deny_policies.append(
        DenyPolicy(
            name="deny-reports",
            attachment_point=f"cloudresourcemanager.googleapis.com/projects/{e.project_number}",
            rules=[
                DenyRule(
                    id="r1",
                    denied_principals=[f"principal://iam.googleapis.com/{e.identity('reports').resource_name.lstrip('/')}"],
                    denied_permissions=["storage.googleapis.com/objects.get"],
                )
            ],
        )
    )
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == DENY


def test_act_as_does_not_grant_token_impersonation(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    e.identity("analytics").iam_policy.bindings.append(
        IamBinding(role="roles/iam.serviceAccountUser", members=[lab.member("reports")])
    )
    assert authorize(e, "reports", "iam.serviceAccounts.actAs", "analytics").decision == ALLOW
    assert authorize(e, "reports", "iam.serviceAccounts.getAccessToken", "analytics").decision == DENY


def test_expected_operation_from_new_network_is_low_severity(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    rt = get_runtime()
    r = ingest_records(rt, [_get_report_from(rt.lab, "192.0.2.77", "src-1")], "fixture")
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert inc["severity"] == "Low"
    assert "unexpected_source" in inc["evidence"]["indicators"]
    assert "unexpected network" in inc["evidence"]["classification"].lower()
    assert "T1078.004" in [m["id"] for m in inc["mitre"]]


def test_ioc_match_adds_known_bad_evidence(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    rt = get_runtime()
    r = ingest_records(rt, [_get_report_from(rt.lab, "198.51.100.9", "ioc-1")], "fixture")
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert "ioc_match" in inc["evidence"]["indicators"] and inc["severity"] == "Medium"
    assert "threat-intelligence indicator" in inc["evidence"]["classification"]


def test_scenarios_flag_attacker_infrastructure(client):
    iid = client.post("/api/scenarios/unauthorized_cloud_run_invocation/run").json()["incidents_created"][0]
    ev = client.get(f"/api/incidents/{iid}").json()["evidence"]
    assert {"ioc_match", "unexpected_source"} <= set(ev["indicators"])
    assert ev["scenario_id"] == "unauthorized_cloud_run_invocation"


def test_analyst_feedback_suggestions_and_precision(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    rt = get_runtime()
    iid = ingest_records(rt, [_get_report_from(rt.lab, "192.0.2.80", "fb-1")], "fixture")["incidents_created"][0]
    r = client.post(f"/api/incidents/{iid}/feedback", json={"disposition": "benign_true_positive", "analyst": "a", "notes": "new office"})
    assert r.status_code == 200
    sug = client.get("/api/threat-rules/suggestions").json()
    assert {"identity": "reports", "add_expected_source_cidr": "192.0.2.80/32"}.items() <= sug["expected_source_candidates"][0].items()
    m = client.get("/api/metrics").json()["analyst_feedback"]
    assert m["reviewed"] == 1 and m["precision"] == 1.0
    bad = client.post(f"/api/incidents/{iid}/feedback", json={"disposition": "maybe", "analyst": "a"})
    assert bad.status_code == 422


def test_processing_latency_is_measured(client):
    client.post("/api/scenarios/excessive_storage_access/run")
    m = client.get("/api/metrics").json()
    assert m["avg_processing_latency_ms"] is not None and m["avg_processing_latency_ms"] >= 0
    assert "fixture" in m["delivery_delay_seconds"]


def test_precautionary_impersonation_strategy_without_observed_session(fixture_env):
    from app.core.simulator import IncidentContext, run_simulation

    env, lab = fixture_env
    r = run_simulation(scenario_env(env, lab, 2), IncidentContext(1, "reports", [], set(), datetime.now(timezone.utc)), lab)
    by = {s["strategy_id"]: s for s in r["strategies"]}
    assert by["DISABLE_SERVICE_ACCOUNT:analytics"]["complete_containment"] is True
    restore = by.get("RESTORE_IAM_BINDINGS:analytics")
    assert restore is None or not restore["recommended"] or r["recommendation"]["strategy_id"] == "DISABLE_SERVICE_ACCOUNT:analytics"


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
