"""GCP logging resilience and configuration-drift detection."""
import json

from app.adapters.gcp_events import CloudLoggingPoller
from app.schemas import ChangeOp

def test_log_poller_scopes_project_and_resumes_after_durable_page():
    from test_gcp_logging_pagination import LoggingClient

    logging = LoggingClient()
    state, handled = {}, []
    def save(checkpoint):
        state.clear()
        state.update(checkpoint)
    poller = CloudLoggingPoller(logging_client=logging, project_id="lab-project", on_records=handled.extend,
                                monitor_state={}, load_checkpoint=lambda: dict(state), save_checkpoint=save)
    assert poller.poll_once() == 1 and state["page_token"] == "next"
    assert poller.poll_once() == 1 and "page_token" not in state
    assert all(call["resource_names"] == ["projects/lab-project"] for call in logging.calls)
    assert logging.calls[0]["filter_"] == logging.calls[1]["filter_"]
    assert [entry["insertId"] for entry in handled] == ["first", "second"]


def test_drift_check_raises_r03_once_and_is_idempotent(client, monkeypatch):
    from datetime import timedelta
    from app.core.lab_model import utcnow
    from app.services import drift
    from app.services.runtime import get_runtime

    rt = get_runtime()
    assert client.post("/api/monitoring/drift-check").json()["drift_findings"] == 0  # baseline: no drift
    sc = json.loads((rt.settings.fixture_dir / "scenario_3.json").read_text())
    rt.adapter.apply_changes([ChangeOp(**rt.lab.render(o)) for o in sc["setup_operations"]])  # change WITHOUT any event
    r = client.post("/api/monitoring/drift-check").json()
    assert r["drift_findings"] == 1 and len(r["incidents_created"]) == 1
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert inc["affected_identity"] == "reports" and "R03" in inc["evidence"]["rules"]
    assert any("configuration-drift" in e["description"] for e in inc["evidence"]["evidence"])
    monkeypatch.setattr(drift, "utcnow", lambda: utcnow() + timedelta(seconds=30))
    again = client.post("/api/monitoring/drift-check").json()
    assert again["stored"] == 0 and again["incidents_created"] == []


def test_drift_covers_service_account_and_bucket_policies(fixture_env):
    from app.services.drift import drift_records
    from app.schemas import IamBinding

    env, lab = fixture_env
    e = env.model_copy(deep=True)
    e.identity("analytics").iam_policy.bindings.append(IamBinding(role="roles/iam.serviceAccountTokenCreator", members=[lab.member("reports")]))
    e.resource("sensitive-bucket").iam_policy.bindings.append(IamBinding(role="roles/storage.objectViewer", members=[lab.member("reports")]))
    names = sorted(r["protoPayload"]["serviceName"] for r in drift_records(e, lab))
    assert names == ["iam.googleapis.com", "storage.googleapis.com"]
    assert drift_records(env, lab) == []


def test_drift_after_remediation_finds_nothing(client):
    from conftest import run_full_workflow

    run_full_workflow(client, "unauthorized_cloud_run_invocation")
    assert client.post("/api/monitoring/drift-check").json()["drift_findings"] == 0  # containment policies are not drift


def test_expected_source_override(fixture_env):
    from app.core.threat_intelligence import DetectionContext, detect
    from helpers import normalized_dataset

    _, lab = fixture_env
    ev = next(e for e in normalized_dataset(lab, "normal") if e["actor_identity"] == "reports")
    ev["source_ip"] = "8.8.8.8"
    ev["data_source"] = "live"
    ev["exercise"] = None
    assert detect([ev], DetectionContext(lab))[0]  # fixture office range -> flagged
    assert detect([dict(ev)], DetectionContext(lab, source_cidrs_override=["8.8.8.8/32"]))[0] == []


def test_normal_gcp_service_activity_is_not_an_incident(fixture_env):
    from app.core.threat_intelligence import DetectionContext, detect
    from helpers import normalized_dataset

    _, lab = fixture_env
    events = normalized_dataset(lab, "normal")
    assert any(e["actor_identity"] == "document" for e in events)
    assert detect(events, DetectionContext(lab))[0] == []


def test_oracle_passes_principal_resource_and_permission(settings, monkeypatch):
    from types import SimpleNamespace
    from google.auth.transport import requests as auth_requests
    from app.adapters.gcp_remediation import GcpLab

    calls = []
    class Session:
        def __init__(self, creds): pass
        def post(self, url, json, timeout):
            calls.append(json)
            return SimpleNamespace(status_code=200, json=lambda: {"access": "GRANTED"})
    monkeypatch.setattr(auth_requests, "AuthorizedSession", Session)
    adapter = GcpLab(settings)
    monkeypatch.setattr(adapter, "_creds", lambda: object())
    item = {"principal_email": "reports@example.com", "resource_name": "//run.googleapis.com/projects/p/locations/r/services/s",
            "permission": "run.routes.invoke", "aegis": "ALLOW"}
    out = adapter.oracle_check([item])
    assert out["agreement"] == 1.0
    assert calls[0]["accessTuple"] == {"principal": item["principal_email"], "fullResourceName": item["resource_name"], "permission": item["permission"]}


def test_processing_latency_ignores_later_evidence(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    client.post("/api/scenarios/unauthorized_cloud_run_invocation/run")
    m1 = client.get("/api/metrics").json()["avg_processing_latency_ms"]
    client.post("/api/monitoring/drift-check")  # adds later evidence to the same open incident
    m2 = client.get("/api/metrics").json()["avg_processing_latency_ms"]
    assert m1 is not None and m1 >= 0 and m2 == m1
    _ = rt


def test_unreadable_organization_guardrails_preserve_unknown(fixture_env):
    from app.core.permissions import UNKNOWN, authorize

    env, lab = fixture_env
    env.guardrail_visibility = "unavailable"
    result = authorize(env, "reports", "storage.objects.get", "report-bucket")
    assert result.decision == UNKNOWN


def _iam_event(event_id, when, event_name, policy="aegistwin-scenario-lambda-invoke", read_only=False):
    from app.services.runtime import get_runtime
    lab = get_runtime().lab
    method = "google.cloud.run.v2.Services.GetIamPolicy" if read_only else "google.cloud.run.v2.Services.SetIamPolicy"
    return {"event_id": event_id, "timestamp": when.isoformat(),
            "resource": {"type": "cloud_run_revision", "labels": {"project_id": lab.project_id, "service_name": lab.names["document-service"]}},
            "protoPayload": {"serviceName": "run.googleapis.com", "methodName": method,
                             "resourceName": lab.full_resource_name("document-service"),
                             "authenticationInfo": {"principalEmail": lab.sa_email("controller")},
                             "requestMetadata": {"callerIp": "10.20.0.15"}, "status": {"code": 0}}}


def test_token_minting_is_not_marked_as_a_policy_read(client):
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import normalize
    from app.services.runtime import get_runtime

    rt = get_runtime()
    record = _iam_event("token-mint", utcnow(), "GenerateAccessToken")
    record["protoPayload"]["serviceName"] = "iamcredentials.googleapis.com"
    record["protoPayload"]["methodName"] = "GenerateAccessToken"
    assert normalize(record, rt.lab, utcnow(), "live")["read_only"] is False


def test_late_authorized_events_do_not_open_follow_ups_and_get_latest_label(client):
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime
    from conftest import run_full_workflow

    out = run_full_workflow(client, "unauthorized_cloud_run_invocation")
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
    op["protoPayload"]["requestMetadata"]["callerIp"] = "1.2.3.4"  # operator public address
    ingest_records(rt, [op], "live")
    assert "1.2.3.4/32" in expected_networks(rt)
    user = _iam_event("user-1", now - timedelta(seconds=5), "GetIamPolicy", read_only=True)
    user["protoPayload"]["authenticationInfo"]["principalEmail"] = rt.lab.sa_email("reports")
    user["protoPayload"]["requestMetadata"]["callerIp"] = "1.2.3.4"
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
    old = {"timestamp": (utcnow() - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    new = {"timestamp": (utcnow() + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")}
    assert _since_start(rt, [old, new]) == [new]
    rt.monitor_not_before = None
    assert _since_start(rt, [old, new]) == [old, new]
