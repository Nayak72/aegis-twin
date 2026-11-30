import pytest

from conftest import reset_lab, run_full_workflow

EXPECT = {
    "excessive_s3_access": {"a0": 1, "disruption": 0.0, "severity": "High"},
    "risky_role_assumption": {"a0": 1, "disruption": 0.0, "severity": "High"},
    "unauthorized_lambda_permission": {"a0": 2, "disruption": 0.0, "severity": "High"},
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
    assert "SIMULATED REPORT" in html.text
    r = reset_lab(client)
    assert r["baseline_verified"] is True
    twin = client.get("/api/twin").json()
    assert any(n["data"]["id"] == "lab-reports-user" for n in twin["graph"]["nodes"])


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
    out = run_full_workflow(client, "unauthorized_lambda_permission")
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
    user = next(i for i in env["identities"] if i["id"] == "lab-reports-user")
    assert any(p["name"] == "aegistwin-scenario-lambda-invoke" for p in user["policies"])
    assert client.get("/api/status").json()["environment_revision"] != before_rev
    # token cannot be reused
    again = client.post(f"/api/incidents/{iid}/rollback", json={"action_id": aid, "operation_token": prev["operation_token"],
                                                              "approved_by": "tester", "acknowledge": True})
    assert again.status_code in (403, 409)
