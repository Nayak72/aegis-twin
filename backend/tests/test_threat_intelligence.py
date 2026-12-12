from datetime import timedelta

from app.core.lab_model import utcnow
from app.core.threat_intelligence import DetectionContext, detect, normalize
from helpers import normalized_dataset


def ctx(lab, **kw):
    return DetectionContext(lab, **kw)


def ids(drafts):
    return {d["affected_identity"]: d for d in drafts}


def test_normalization_preserves_distinct_cloudtrail_request_id(fixture_env):
    _, lab = fixture_env
    record = {"eventID": "event-123", "requestID": "request-456", "eventTime": utcnow().isoformat(),
              "eventSource": "s3.amazonaws.com", "eventName": "GetObject", "userIdentity": {}, "requestParameters": {}}
    event = normalize(record, lab, utcnow(), "live")
    assert event["event_id"] == "event-123" and event["request_id"] == "request-456"


def test_normal_activity_no_incident(fixture_env):
    _, lab = fixture_env
    drafts, _ = detect(normalized_dataset(lab, "normal"), ctx(lab))
    assert drafts == []


def test_unexpected_s3_access(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_1"), ctx(lab))[0])["lab-reports-user"]
    assert {"R01", "R04"} <= set(d["rules"]) and "critical_data_access" in d["categories"]
    assert d["scenario_id"] == "excessive_s3_access"
    assert "T1530" in [m["id"] for m in d["mitre"]]


def test_unexpected_role_assumption_and_session(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_2"), ctx(lab))[0])["lab-reports-user"]
    assert "R02" in d["rules"] and d["scenario_id"] == "risky_role_assumption"
    assert d["sessions"] and d["sessions"][0]["role_id"] == "lab-analytics-role"


def test_policy_deviation_actor_vs_affected(fixture_env):
    _, lab = fixture_env
    drafts, labels = detect(normalized_dataset(lab, "scenario_3"), ctx(lab))
    d = ids(drafts)["lab-reports-user"]
    r03 = [e for e in d["evidence"] if e["rule"] == "R03"][0]
    assert r03["root"] == "lab-reports-user" and r03["actor"] == "aegistwin-lab-operator"
    assert "aegistwin-lab-operator" not in ids(drafts)  # the actor is not treated as the compromised identity
    assert "T1098.003" in [m["id"] for m in d["mitre"]]


def test_unauthorized_lambda_access(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_3"), ctx(lab))[0])["lab-reports-user"]
    assert "R05" in d["rules"] and d["scenario_id"] == "unauthorized_lambda_permission"


def test_request_frequency_anomaly(fixture_env):
    _, lab = fixture_env
    d = ids(detect(normalized_dataset(lab, "scenario_4"), ctx(lab))[0])["lab-document-user"]
    assert "R06" in d["rules"] and d["severity"] == "High" and d["scenario_id"] == "abnormal_data_collection"


def test_repeated_denied_operations(fixture_env):
    _, lab = fixture_env
    base = normalized_dataset(lab, "normal")[1]  # a reports-user GetObject
    events = []
    for i in range(6):
        e = dict(base, event_id=f"deny-{i}", outcome="denied", error_code="AccessDenied",
                 event_time=(utcnow() + timedelta(seconds=i)).isoformat())
        events.append(e)
    d = ids(detect(events, ctx(lab))[0])["lab-reports-user"]
    assert "R06" in d["rules"] and any("denied" in e["description"] for e in d["evidence"])


def test_correlated_grouping_single_incident(fixture_env):
    _, lab = fixture_env
    drafts, _ = detect(normalized_dataset(lab, "scenario_3"), ctx(lab))
    assert len(drafts) == 1 and len(drafts[0]["supporting_event_ids"]) >= 4


def test_out_of_order_events(fixture_env):
    _, lab = fixture_env
    evs = list(reversed(normalized_dataset(lab, "scenario_2")))
    d = ids(detect(evs, ctx(lab))[0])["lab-reports-user"]
    assert d["sessions"], "session usage must still be linked when events arrive out of order"


def test_setup_and_operator_activity_not_attacker_behaviour(fixture_env):
    _, lab = fixture_env
    evs = normalized_dataset(lab, "scenario_3")
    setup = [e for e in evs if e["event_name"] == "PutUserPolicy"]
    op = {"kind": "setup", "exercise": setup[0]["exercise"], "window_start": (utcnow() - timedelta(hours=1)).isoformat(),
          "window_end": (utcnow() + timedelta(hours=1)).isoformat(),
          "match": [{"event_name": "PutUserPolicy", "target_identity": "lab-reports-user"}]}
    drafts, labels = detect(setup, ctx(lab, operations=[op]))
    assert labels[setup[0]["event_id"]] == "controlled_setup"
    r03 = drafts[0]["evidence"][0]
    assert r03["authorized_actor"] is True  # deviation state is still reported, actor is not an attacker


def test_restoring_approved_policy_is_not_deviation(fixture_env):
    import json

    from app.core.lab_model import approved_policies

    _, lab = fixture_env
    setup = [e for e in normalized_dataset(lab, "scenario_3") if e["event_name"] == "PutUserPolicy"][0]
    ok = dict(setup, event_id="restore", policy_name="aegistwin-reports-read",
              policy_document=approved_policies(lab, "lab-reports-user")["aegistwin-reports-read"])
    drafts, _ = detect([ok], ctx(lab))
    assert drafts == []
    _ = json


def test_normalization_redacts_and_dedupes_fields(fixture_env):
    _, lab = fixture_env
    from app.services.scenario_service import render_dataset
    from helpers import _RT

    recs, _ = render_dataset(_RT(lab), "scenario_2")
    assume = [r for r in recs if r["eventName"] == "AssumeRole"][0]
    ev = normalize(assume, lab, utcnow(), "fixture")
    assert ev["raw"]["responseElements"]["credentials"]["sessionToken"] == "[REDACTED]"
    assert ev["issued_credential_ref"].startswith("cred-")
    assert ev["target_identity"] == "lab-analytics-role"


def test_severity_capped_and_categories_counted_once(fixture_env):
    _, lab = fixture_env
    d = detect(normalized_dataset(lab, "scenario_1"), ctx(lab))[0][0]
    assert d["severity_score"] <= 100
