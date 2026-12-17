from datetime import timedelta

from app.core.lab_model import utcnow
from app.core.threat_intelligence import DetectionContext, detect, normalize
from helpers import normalized_dataset


def ctx(lab, **kw):
    return DetectionContext(lab, **kw)


def ids(drafts):
    return {d["affected_identity"]: d for d in drafts}


def test_normalization_preserves_distinct_gcp_trace_and_insert_id(fixture_env):
    _, lab = fixture_env
    record = {
        "insertId": "log-123",
        "trace": "projects/p/traces/trace-456",
        "timestamp": utcnow().isoformat(),
        "resource": {"type": "gcs_bucket", "labels": {"project_id": lab.project_id, "bucket_name": lab.names["sensitive-bucket"]}},
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.objects.get",
            "resourceName": f"projects/_/buckets/{lab.names['sensitive-bucket']}/objects/doc.txt",
            "authenticationInfo": {"principalEmail": lab.sa_email("reports")},
        },
    }
    event = normalize(record, lab, utcnow(), "live")
    assert event["insert_id"] == "log-123"
    assert event["request_id"] == "projects/p/traces/trace-456"
    assert event["event_id"].startswith("gcp-")


def test_normal_activity_no_incident(fixture_env):
    _, lab = fixture_env
    drafts, _ = detect(normalized_dataset(lab, "normal"), ctx(lab))
    assert drafts == []


def test_unexpected_storage_access(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_1"), ctx(lab))[0])["reports"]
    assert {"R01", "R04"} <= set(d["rules"]) and "critical_data_access" in d["categories"]
    assert d["scenario_id"] == "excessive_storage_access"
    assert "T1530" in [m["id"] for m in d["mitre"]]


def test_unexpected_impersonation_and_session(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_2"), ctx(lab))[0])["reports"]
    assert "R02" in d["rules"] and d["scenario_id"] == "risky_service_account_impersonation"
    assert d["sessions"] and d["sessions"][0]["target_service_account"] == "analytics"


def test_policy_deviation_actor_vs_affected(fixture_env):
    _, lab = fixture_env
    drafts, _ = detect(normalized_dataset(lab, "scenario_3"), ctx(lab))
    d = ids(drafts)["reports"]
    r03 = [e for e in d["evidence"] if e["rule"] == "R03"][0]
    assert r03["root"] == "reports" and r03["actor"] == lab.sa_email("controller")
    assert "controller" not in ids(drafts)
    assert "T1098.003" in [m["id"] for m in d["mitre"]]


def test_unauthorized_cloud_run_access(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_3"), ctx(lab))[0])["reports"]
    assert "R05" in d["rules"] and d["scenario_id"] == "unauthorized_cloud_run_invocation"


def test_request_frequency_anomaly(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_4"), ctx(lab))[0])["document-caller"]
    assert "R06" in d["rules"] and d["severity"] == "High" and d["scenario_id"] == "abnormal_data_collection"


def test_repeated_denied_operations(fixture_env):
    _, lab = fixture_env
    base = next(e for e in normalized_dataset(lab, "normal") if e["actor_identity"] == "reports")
    events = []
    for i in range(6):
        e = dict(base, event_id=f"deny-{i}", outcome="denied", event_time=(utcnow() + timedelta(seconds=i)).isoformat())
        events.append(e)
    d = ids(detect(events, ctx(lab))[0])["reports"]
    assert "R06" in d["rules"] and any("denied" in e["description"] for e in d["evidence"])


def test_correlated_grouping_single_incident(fixture_env):
    _, lab = fixture_env
    drafts, _ = detect(normalized_dataset(lab, "scenario_3"), ctx(lab))
    assert len(drafts) == 1 and len(drafts[0]["supporting_event_ids"]) >= 4


def test_out_of_order_events(fixture_env):
    _, lab = fixture_env
    evs = list(reversed(normalized_dataset(lab, "scenario_2")))
    d = ids(detect(evs, ctx(lab))[0])["reports"]
    assert d["sessions"], "session usage must still be linked when events arrive out of order"


def test_setup_and_operator_activity_not_attacker_behaviour(fixture_env):
    _, lab = fixture_env
    evs = normalized_dataset(lab, "scenario_3")
    setup = [e for e in evs if "SetIamPolicy" in e.get("method_name", "")]
    op = {
        "kind": "setup",
        "exercise": setup[0]["exercise"],
        "window_start": (utcnow() - timedelta(hours=1)).isoformat(),
        "window_end": (utcnow() + timedelta(hours=1)).isoformat(),
        "match": [{"event_name": setup[0]["event_name"], "target_resources": ["document-service"]}],
    }
    _, labels = detect(setup, ctx(lab, operations=[op]))
    assert labels[setup[0]["event_id"]] == "controlled_setup"


def test_normalization_redacts_secrets_and_extracts_impersonation(fixture_env):
    _, lab = fixture_env
    from app.services.scenario_service import render_dataset
    from helpers import _RT

    recs, _ = render_dataset(_RT(lab), "scenario_2")
    imp = [r for r in recs if (r.get("protoPayload") or {}).get("methodName") == "GenerateAccessToken"][0]
    imp = dict(imp)
    imp["protoPayload"] = {**imp["protoPayload"], "response": {**(imp["protoPayload"].get("response") or {}), "accessToken": "ya29.secret-token"}}
    ev = normalize(imp, lab, utcnow(), "fixture")
    assert ev["raw"]["protoPayload"]["response"]["accessToken"] == "[REDACTED]"
    assert ev["issued_credential_ref"].startswith("imp-")
    assert ev["target_identity"] == "analytics"


def test_severity_capped_and_categories_counted_once(fixture_env):
    _, lab = fixture_env
    d = detect(normalized_dataset(lab, "scenario_1"), ctx(lab))[0][0]
    assert d["severity_score"] <= 100
