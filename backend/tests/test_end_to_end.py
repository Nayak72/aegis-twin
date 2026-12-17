import pytest

from conftest import reset_lab, run_full_workflow

EXPECT = {
    "excessive_storage_access": {"a0": 1, "disruption": 0.0, "severity": "High"},
    "risky_service_account_impersonation": {"a0": 1, "disruption": 0.0, "severity": "High"},
    "unauthorized_cloud_run_invocation": {"a0": 2, "disruption": 0.0, "severity": "High"},
    "abnormal_data_collection": {"a0": 2, "disruption": 0.8, "severity": "High"},
}


@pytest.mark.parametrize("scenario_id", list(EXPECT))
def test_full_workflow(client, scenario_id):
    out = run_full_workflow(client, scenario_id)
    inc = client.get(f"/api/incidents/{out['incident_id']}").json()
    assert inc["scenario_id"] == scenario_id
    assert inc["severity"] == EXPECT[scenario_id]["severity"]
    assert len(out["analysis"]["analysis"]["reachable_critical"]) == EXPECT[scenario_id]["a0"]
    v = out["verification"]
    assert v["security_status"] == "PASS"
    assert v["result"]["critical_assets_still_reachable"] == []
    assert v["actual_disruption"] == pytest.approx(EXPECT[scenario_id]["disruption"])
    assert v["result"]["prediction_matched"] == "PASS"
    assert inc["status"] == "VERIFIED"
    if scenario_id == "abnormal_data_collection":
        assert v["result"]["document_service"] == "FAIL"  # real (predicted) outage is reported, not hidden
    else:
        assert v["result"]["document_service"] == "PASS" and v["result"]["reporting_service"] == "PASS"
    rep = out["report"]
    assert rep["report_type"].startswith("SIMULATED")
    assert rep["verification"]["security_objective"] == "PASS"
    html = client.get(f"/api/incidents/{out['incident_id']}/report?format=html")
    assert "SIMULATED (Fixture Mode)" in html.text
    r = reset_lab(client)
    assert r["baseline_verified"] is True
    twin = client.get("/api/twin").json()
    assert any(n["data"]["id"] == "reports" for n in twin["graph"]["nodes"])


def test_normal_activity_creates_no_incident(client):
    r = client.post("/api/events/replay", json={"dataset": "normal"}).json()
    assert r["stored"] > 0
    assert r["incidents_created"] == []


def test_duplicate_events_do_not_duplicate_incidents(client):
    from app.services import scenario_service
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime

    rt = get_runtime()
    records, _ = scenario_service.render_dataset(rt, "scenario_1")
    first = ingest_records(rt, records, "fixture")
    second = ingest_records(rt, records, "fixture")
    assert len(first["incidents_created"]) == 1
    assert second["stored"] == 0 and second["duplicates"] == len(records)
    assert second["incidents_created"] == []
    assert len(client.get("/api/incidents").json()) == 1


def test_rollback_restores_previous_state(client):
    out = run_full_workflow(client, "unauthorized_cloud_run_invocation")
    iid, aid = out["incident_id"], out["approval"]["id"]
    before_rev = client.get("/api/status").json()["environment_revision"]
    prev = client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "preview_only": True}).json()
    assert prev["warnings"], "rolling back to the vulnerable config must warn"
    r = client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "operation_token": prev["operation_token"],
                                                          "approved_by": "tester", "acknowledge": True})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "SUCCEEDED"
    assert client.get(f"/api/incidents/{iid}").json()["status"] == "ROLLED_BACK"
    env = client.get("/api/environment").json()["environment"]
    svc = next(r for r in env["resources"] if r["id"] == "document-service")
    assert any(b["role"] == "roles/run.invoker" and any("aegistwin-reports@" in m for m in b["members"]) for b in svc["iam_policy"]["bindings"])
    assert client.get("/api/status").json()["environment_revision"] != before_rev
    # token cannot be reused
    again = client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "operation_token": prev["operation_token"],
                                                              "approved_by": "tester", "acknowledge": True})
    assert again.status_code in (403, 409)


def test_four_scenarios_back_to_back_stay_separate(client):
    """Running the 4 scenarios one after another (as in a demo) must give 4 correctly classified, independent incidents."""
    from conftest import reset_lab

    seen = []
    for sid in ["excessive_storage_access", "risky_service_account_impersonation", "unauthorized_cloud_run_invocation", "abnormal_data_collection"]:
        run = client.post(f"/api/scenarios/{sid}/run").json()
        assert len(run["incidents_created"]) == 1, (sid, run)
        inc = client.get(f"/api/incidents/{run['incidents_created'][0]}").json()
        assert inc["scenario_id"] == sid and not inc["title"].startswith("Follow-up"), (sid, inc["title"])
        assert all(e["event_id"].startswith("gcp-") for e in inc["evidence"]["evidence"]), sid
        assert "None" not in " ".join(e["description"] for e in inc["evidence"]["evidence"])
        seen.append(inc["id"])
        client.post(f"/api/incidents/{inc['id']}/analyze")
        assert len(client.get(f"/api/incidents/{inc['id']}").json()["analysis"]["attack"]["reachable_critical"]) >= 1
        reset_lab(client)
    assert len(set(seen)) == 4


def test_stale_flag_active_count_and_readable_labels(client):
    from conftest import reset_lab

    run = client.post("/api/scenarios/risky_service_account_impersonation/run").json()
    iid = run["incidents_created"][0]
    inc = client.get(f"/api/incidents/{iid}").json()
    assert all("controlled_" not in e["description"] for e in inc["evidence"]["evidence"])
    a = client.post(f"/api/incidents/{iid}/analyze").json()
    session_start = next(s for s in a["analysis"]["start_nodes"] if s["type"] == "IMPERSONATION_SESSION")
    assert "reports" in session_start["label"]
    client.post(f"/api/incidents/{iid}/simulate")
    assert client.get(f"/api/incidents/{iid}/strategies").json()["stale"] is False
    assert client.get("/api/metrics").json()["active_incidents"] == 1
    reset_lab(client)  # configuration changes after the simulation
    assert client.get(f"/api/incidents/{iid}/strategies").json()["stale"] is True
    out = run_full_workflow(client, "excessive_storage_access")
    m = client.get("/api/metrics").json()
    assert client.get(f"/api/incidents/{out['incident_id']}").json()["status"] == "VERIFIED"
    assert m["active_incidents"] == 1  # the verified incident is no longer active; the stale one still is


def test_replay_events_are_not_explained_by_live_operations(client):
    """A replay overlapping a live verification window must still be analysed as attacker activity of its own run."""
    from datetime import timedelta

    from app.core.lab_model import utcnow
    from app.database import session_scope
    from app.services.incident_service import record_operation
    from app.services.scenario_service import replay

    from app.services.runtime import get_runtime

    with session_scope() as db:  # a live verification window covering 'now' for the reports user
        record_operation(db, "verification", "incident-x", {
            "match": [{"actor_identity": "reports", "event_name": n} for n in ("iam.serviceAccounts.getAccessToken", "storage.objects.get", "run.routes.invoke")],
            "window_start": (utcnow() - timedelta(hours=1)).isoformat(), "window_end": (utcnow() + timedelta(hours=1)).isoformat()})
    r = replay(get_runtime(), "scenario_2")
    inc = client.get(f"/api/incidents/{r['incidents_created'][0]}").json()
    assert inc["scenario_id"] == "risky_service_account_impersonation" and "R02" in inc["evidence"]["rules"]
    assert inc["title"] == "Risky service account impersonation and Firestore exposure"


def test_role_session_access_classified_as_scenario_2_even_without_assume_event(fixture_env):
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import DetectionContext, detect, normalize
    from helpers import normalized_dataset

    _, lab = fixture_env
    evs = [e for e in normalized_dataset(lab, "scenario_2")]
    # drop the AssumeRole record's detection weight by labelling it as an authorized op of the same run
    exercise = evs[0]["exercise"]
    assume = next(e for e in evs if e["event_name"] == "iam.serviceAccounts.getAccessToken")
    op = {"kind": "verification", "exercise": exercise, "window_start": "2000-01-01T00:00:00+00:00",
          "window_end": "2100-01-01T00:00:00+00:00", "match": [{"event_id": assume["event_id"]}]}
    drafts, _ = detect(evs, DetectionContext(lab, operations=[op]))
    d = next(x for x in drafts if x["affected_identity"] == "reports")
    assert "R02" not in d["rules"] and d["scenario_id"] == "risky_service_account_impersonation"  # classified via the role session
    _ = (normalize, utcnow)


def test_reevaluate_refreshes_open_incident_classification(client):
    from app.database import session_scope
    from app.models import IncidentRow
    import json as _json

    iid = client.post("/api/scenarios/risky_service_account_impersonation/run").json()["incidents_created"][0]
    with session_scope() as db:  # simulate an incident stored by an older, wrong rule set
        row = db.get(IncidentRow, iid)
        ev = _json.loads(row.evidence_json); ev["classification"] = "old"; row.evidence_json = _json.dumps(ev)
        row.scenario_id, row.title = "unauthorized_cloud_run_invocation", "wrong"
    r = client.post("/api/incidents/reevaluate").json()
    assert iid in r["incidents_updated"] and r["incidents_created"] == []
    inc = client.get(f"/api/incidents/{iid}").json()
    assert inc["scenario_id"] == "risky_service_account_impersonation" and inc["title"] == "Risky service account impersonation and Firestore exposure"
    assert client.post("/api/incidents/reevaluate").json()["incidents_updated"] == []  # idempotent


def test_replayed_normal_baseline_uses_recorded_networks_and_reevaluation_closes_stale(client):
    from app.services.runtime import get_runtime
    from app.services.scenario_service import replay

    rt = get_runtime()
    rt.settings.expected_source_cidrs = ["198.18.0.1/32"]  # a live deployment's network
    assert replay(rt, "normal")["incidents_created"] == []  # recorded office network is still expected for recorded data
    # an untouched incident that current rules no longer support is closed by re-evaluation
    rt.settings.expected_source_cidrs = []
    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    from app.database import session_scope
    from app.models import IncidentRow
    import json as _json
    with session_scope() as db:
        row = db.get(IncidentRow, iid)
        ev = _json.loads(row.evidence_json); ev["supporting_event_ids"] = ["no-such-evidence-but-in-window"]
        row.evidence_json = _json.dumps(ev)
    r = client.post("/api/incidents/reevaluate").json()
    assert r["incidents_created"] == []


def test_verification_window_closes_when_probes_finish(client):
    """Live CloudTrail events carry no exercise id, so an open verification window used to swallow the NEXT scenario's
    activity by the same lab identities (it was classified as AegisTwin's own probes and never detected)."""
    import json
    from datetime import timedelta

    from sqlalchemy import select

    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import parse_time
    from app.database import session_scope
    from app.models import OperationRow

    run_full_workflow(client, "unauthorized_cloud_run_invocation")
    finished = utcnow()
    with session_scope() as db:
        rows = db.scalars(select(OperationRow).where(OperationRow.kind == "verification")).all()
        assert rows
        end = parse_time(json.loads(rows[-1].details_json)["window_end"])
    assert end <= finished + timedelta(minutes=1)  # closed shortly after the probes, not 30 minutes later
