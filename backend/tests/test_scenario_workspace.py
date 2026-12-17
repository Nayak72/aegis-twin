"""Scenario-centric workspace: registry, migration, state machine, isolation, graph stages, diff, service status,
edge highlighting, revision hash, approval binding, rollback/reset and reports."""
import json
import sqlite3

import pytest

IDS = ["excessive_storage_access", "risky_service_account_impersonation", "unauthorized_cloud_run_invocation", "abnormal_data_collection"]


def flow(client, sid, *, execute=True, verify=True):
    run = client.post(f"/api/scenarios/{sid}/run")
    assert run.status_code == 200, run.text
    rid = run.json()["run_id"]
    assert client.post(f"/api/scenarios/{sid}/analyze", json={"run_id": rid}).status_code == 200
    st = client.post(f"/api/scenarios/{sid}/simulate", json={"run_id": rid})
    assert st.status_code == 200, st.text
    st = st.json()
    out = {"run_id": rid, "strategies": st}
    if not execute:
        return out
    rec = st["recommendation"]["strategy_id"]
    ap = client.post(f"/api/scenarios/{sid}/approve", json={"run_id": rid, "simulation_id": st["simulation_id"], "strategy_id": rec,
                                                            "approved_by": "tester", "acknowledge": True})
    assert ap.status_code == 200, ap.text
    ap = ap.json()
    ex = client.post(f"/api/scenarios/{sid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"],
                                                               "binding": ap["binding"]})
    assert ex.status_code == 200, ex.text
    out.update(approval=ap, execution=ex.json())
    if verify:
        v = client.post(f"/api/scenarios/{sid}/verify", json={"run_id": rid})
        assert v.status_code == 200, v.text
        out["verification"] = v.json()
    return out


# ---------------------------------------------------------------------------------------------- 1. registry
def test_scenario_summary_is_evidence_backed(client):
    assert all(s["summary"] is None for s in client.get("/api/scenarios").json())
    flow(client, IDS[0])
    s1 = client.get("/api/scenarios").json()[0]["summary"]
    assert s1["severity"] and s1["critical_before"] and s1["critical_after"] == [] and s1["security_status"] == "PASS"


def test_registry_exactly_four_in_order(client):
    data = client.get("/api/scenarios").json()
    assert [s["id"] for s in data] == IDS
    assert all(s["status"] == "READY" and s["active"] is False for s in data)
    assert all("setup_operations" not in s for s in data)


def test_registry_rejects_fifth_scenario(tmp_path):
    import shutil
    from pathlib import Path

    from app.core.scenario_registry import RegistryError, ScenarioRegistry

    src = Path(__file__).resolve().parents[2] / "data" / "fixtures"
    for f in src.glob("scenario_*.json"):
        shutil.copy(f, tmp_path / f.name)
    extra = json.loads((src / "scenario_1.json").read_text())
    extra.update(id="unknown_generic", number=5)
    (tmp_path / "scenario_5.json").write_text(json.dumps(extra))
    with pytest.raises(RegistryError):
        ScenarioRegistry(tmp_path)


# ---------------------------------------------------------------------------------------------- 2. migration
def test_migration_backs_up_and_adds_columns(tmp_path):
    from app import database
    from app.services.scenario_workspace import migrate_legacy

    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE incidents (id INTEGER PRIMARY KEY, title VARCHAR(200), scenario_id VARCHAR(64), "
                "affected_identity VARCHAR(128), severity VARCHAR(16), severity_score INTEGER, status VARCHAR(32), "
                "evidence_json TEXT, mitre_json TEXT, analysis_json TEXT, mode VARCHAR(16), detected_at DATETIME, updated_at DATETIME)")
    now = "2026-01-01 00:00:00"
    con.execute("INSERT INTO incidents VALUES (1,'S1','excessive_storage_access','lab-reports-user','High',70,'VERIFIED','{}','[]',"
                "'{\"stage_times\": {\"DETECTED\": 1, \"VERIFIED\": 2}}','fixture',?,?)", (now, now))
    con.execute("INSERT INTO incidents VALUES (2,'?',NULL,'lab-reports-user','Low',10,'DETECTED','{}','[]','{}','fixture',?,?)", (now, now))
    con.commit()
    con.close()
    database.init_engine(f"sqlite:///{db.as_posix()}")
    assert list(tmp_path.glob("old.db.bak-*")), "backup must be written before ALTER"
    cols = {r[1] for r in sqlite3.connect(db).execute("PRAGMA table_info(incidents)")}
    assert "run_id" in cols

    class _RT:
        pass

    out = migrate_legacy(_RT())
    assert out["migrated_incidents"] == [1] and out["unclassified_incidents"] == [2]
    con = sqlite3.connect(db)
    assert con.execute("SELECT run_id, scenario_id, archived, status FROM scenario_runs").fetchall() == \
        [("legacy-1", "excessive_storage_access", 1, "VERIFIED")]
    assert con.execute("SELECT count(*) FROM incidents").fetchone()[0] == 2  # nothing deleted
    assert migrate_legacy(_RT()) == {"skipped": True}


# ---------------------------------------------------------------------------------------------- 3. state machine
def test_unexecuted_workspace_has_null_runtime_fields(client):
    w = client.get("/api/scenarios/excessive_storage_access/workspace").json()
    assert w["status"] == "READY" and w["run"] is None
    assert w["incident"] is None and w["verification"] is None and w["simulation"] is None


def test_out_of_order_steps_rejected(client):
    sid = IDS[0]
    assert client.post(f"/api/scenarios/{sid}/analyze", json={}).status_code == 409  # not run
    rid = client.post(f"/api/scenarios/{sid}/run").json()["run_id"]
    assert client.post(f"/api/scenarios/{sid}/simulate", json={"run_id": rid}).status_code == 409  # not analyzed
    assert client.post(f"/api/scenarios/{sid}/verify", json={"run_id": rid}).status_code == 409


def test_transition_table_never_marks_dry_run_remediated():
    from app.services.scenario_workspace import TRANSITIONS

    assert "REMEDIATED" not in TRANSITIONS["APPROVED"]
    assert TRANSITIONS["REMEDIATING"] >= {"REMEDIATED", "APPROVED"}
    assert TRANSITIONS["RESET"] == set()


# ---------------------------------------------------------------------------------------------- 4. isolation
def test_single_active_scenario_and_baseline_restored_between_runs(client):
    from app.services.runtime import get_runtime
    from app.services.lab_reset import reset_ops

    first = client.post(f"/api/scenarios/{IDS[0]}/run").json()
    second = client.post(f"/api/scenarios/{IDS[1]}/run").json()
    active = client.get("/api/scenarios/active").json()["active"]
    assert active["scenario_id"] == IDS[1] and active["run_id"] == second["run_id"]
    hist = client.get(f"/api/scenarios/{IDS[0]}/history").json()
    assert hist[0]["run_id"] == first["run_id"] and hist[0]["status"] == "RESET" and hist[0]["archived"]
    assert second["baseline_restoration"], "S1 setup policy must be removed before S2"
    base = client.get(f"/api/scenarios/{IDS[1]}/graph?stage=baseline").json()
    clean = client.get(f"/api/scenarios/{IDS[0]}/graph?stage=baseline").json()  # derived from current - S2 policy removed
    assert base["counts"]["edges"] == clean["counts"]["edges"]
    rt = get_runtime()
    remaining = reset_ops(rt.environment(fresh=True), rt.lab, True)
    assert all(not (o.target == "sensitive-bucket" and o.member == rt.lab.member("reports")) for o in remaining)


# ---------------------------------------------------------------------------------------------- 5. graph endpoint
def test_graph_stages_and_unavailable_banners(client):
    sid = IDS[0]
    prev = client.get(f"/api/scenarios/{sid}/graph?stage=attack").json()
    assert prev["preview"] is True and prev["available"]
    assert client.get(f"/api/scenarios/{sid}/graph?stage=actual").json()["available"] is False
    assert client.get(f"/api/scenarios/{sid}/graph?stage=bogus").status_code == 400
    out = flow(client, sid, verify=False)
    pred = client.get(f"/api/scenarios/{sid}/graph?stage=predicted&simulation_id={out['strategies']['simulation_id']}").json()
    assert pred["available"] and pred["diff"]["counts"]["edges_before"] == 15 and pred["diff"]["counts"]["edges_after"] == 14
    actual = client.get(f"/api/scenarios/{sid}/graph?stage=actual").json()
    assert actual["available"] is False and "verif" in actual["reason"]
    stale = client.get(f"/api/scenarios/{sid}/graph?stage=predicted&simulation_id=sim-0").json()
    assert stale["available"] is False


@pytest.mark.parametrize("sid,before,after", [(IDS[0], 15, 14), (IDS[1], 17, 14), (IDS[2], 15, 14), (IDS[3], 14, 13)])
def test_recommended_strategy_edge_deltas(client, sid, before, after):
    st = flow(client, sid, execute=False)["strategies"]
    rec = next(r for r in st["strategy_results"] if r["strategy_id"] == st["recommendation"]["strategy_id"])
    c = rec["graph_diff"]["counts"]
    assert (c["edges_before"], c["edges_after"]) == (before, after)
    assert all(k in rec for k in ("predicted_graph", "services_after", "service_diff", "planned_changes", "risk_reduction",
                                  "disruption", "score", "residual_paths", "removed_paths", "unknown_outcomes",
                                  "applicability", "execution_eligibility"))
    assert st["evaluation_timestamp"] and st["before_graph"]


# ---------------------------------------------------------------------------------------------- 6. graph diff
def test_diff_overlay_tombstones_are_not_traversable():
    from app.core.graph_diff import diff_overlay, graph_diff

    a = {"nodes": [{"data": {"id": "u"}}, {"data": {"id": "b"}}],
         "edges": [{"data": {"id": "u|CAN_READ|b", "source": "u", "target": "b", "attack_edge": True, "status": "allow"}}]}
    b = {"nodes": [{"data": {"id": "u"}}, {"data": {"id": "b"}}], "edges": []}
    d = graph_diff(a, b)
    assert d["removed_attack_edges"] == ["u|CAN_READ|b"] and d["counts"]["edges_after"] == 0
    ov = diff_overlay(a, b, d)
    tomb = ov["edges"][0]["data"]
    assert tomb["diff"] == "removed" and tomb["traversable"] is False and tomb["on_path"] is False


# ---------------------------------------------------------------------------------------------- 7. service status
def test_s4_document_service_unavailable_and_reporting_operational(client):
    out = flow(client, IDS[3])
    rec = next(r for r in out["strategies"]["strategy_results"] if r["recommended"])
    assert rec["disruption"] == pytest.approx(0.8)
    nodes = {n["data"]["id"]: n["data"] for n in client.get(f"/api/scenarios/{IDS[3]}/graph?stage=actual").json()["graph"]["nodes"]}
    assert nodes["document-service"]["status"] == "unavailable"
    assert nodes["reporting-service"]["status"] == "operational"


def test_service_status_values(fixture_env):
    from app.core.dependencies import evaluate_services

    env, _ = fixture_env
    assert {s["operational_status"] for s in evaluate_services(env)} == {"operational"}
    env.services_running = False
    assert {s["operational_status"] for s in evaluate_services(env)} == {"stopped"}


# ---------------------------------------------------------------------------------------------- 8. parallel edges
def test_attack_highlight_never_marks_runs_as_or_requires(client):
    for sid in IDS:
        flow(client, sid, execute=False)
        g = client.get(f"/api/scenarios/{sid}/graph?stage=attack").json()["graph"]
        on = [e["data"] for e in g["edges"] if e["data"]["on_path"]]
        assert on, sid
        assert all(e["type"] not in ("RUNS_AS", "REQUIRES") for e in on), sid


# ---------------------------------------------------------------------------------------------- 9. revision hash
def test_revision_covers_authorization_state_only(fixture_env):
    from datetime import datetime, timezone

    from app.core.changes import environment_revision
    from app.schemas import DenyPolicy, IamBinding

    env, _ = fixture_env
    r0 = environment_revision(env)
    e = env.model_copy(deep=True)
    e.discovered_at = datetime(2030, 1, 1, tzinfo=timezone.utc)
    e.identities[0].last_used = datetime(2030, 1, 1, tzinfo=timezone.utc)
    assert environment_revision(e) == r0
    for mutate in (lambda x: x.identities[0].labels.update(team="x"), lambda x: x.resources[0].tags.update(exposure="public"),
                   lambda x: setattr(x.services[0], "criticality", 99),
                   lambda x: x.deny_policies.append(DenyPolicy(name="deny-all", attachment_point=f"projects/{x.project_id}")),
                   lambda x: x.project_iam_policy.bindings.append(IamBinding(role="roles/run.invoker", members=["user:test@example.com"]))):
        e = env.model_copy(deep=True)
        mutate(e)
        assert environment_revision(e) != r0


# ---------------------------------------------------------------------------------------------- 10. approval binding
def test_binding_mismatch_and_simulation_only_blocked(client):
    sid = IDS[0]
    out = flow(client, sid, execute=False)
    st = out["strategies"]
    assert client.post(f"/api/scenarios/{sid}/approve", json={"run_id": out["run_id"], "simulation_id": st["simulation_id"],
                       "strategy_id": "STOP_APPLICATION_CLIENTS", "approved_by": "t", "acknowledge": True}).status_code == 409
    assert client.post(f"/api/scenarios/{sid}/approve", json={"run_id": out["run_id"], "simulation_id": "sim-0",
                       "strategy_id": st["recommendation"]["strategy_id"], "approved_by": "t", "acknowledge": True}).status_code == 409
    ap = client.post(f"/api/scenarios/{sid}/approve", json={"run_id": out["run_id"], "simulation_id": st["simulation_id"],
                     "strategy_id": st["recommendation"]["strategy_id"], "approved_by": "t", "acknowledge": True}).json()
    bad = {**ap["binding"], "op_digest": "0" * 16}
    r = client.post(f"/api/scenarios/{sid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"], "binding": bad})
    assert r.status_code == 409 and r.json()["error"]["code"] == "binding_mismatch"
    # re-running simulation invalidates the approval
    client.post(f"/api/scenarios/{sid}/simulate", json={"run_id": out["run_id"]})
    assert client.get(f"/api/scenarios/{sid}/workspace").json()["approval"] is None
    r = client.post(f"/api/scenarios/{sid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"],
                                                              "binding": ap["binding"]})
    assert r.status_code == 409


def test_archived_run_cannot_execute(client):
    sid = IDS[0]
    out = flow(client, sid, execute=False)
    st = out["strategies"]
    ap = client.post(f"/api/scenarios/{sid}/approve", json={"run_id": out["run_id"], "simulation_id": st["simulation_id"],
                     "strategy_id": st["recommendation"]["strategy_id"], "approved_by": "t", "acknowledge": True}).json()
    client.post(f"/api/scenarios/{IDS[2]}/run")  # archives the S1 run
    r = client.post(f"/api/scenarios/{sid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"],
                                                              "binding": ap["binding"]})
    assert r.status_code == 409


# ---------------------------------------------------------------------------------------------- 11. rollback / reset
def test_rollback_then_reset_archives_run(client):
    from conftest import reset_lab

    sid = IDS[0]
    out = flow(client, sid)
    assert out["verification"]["run_status"] == "VERIFIED"
    pv = client.post(f"/api/scenarios/{sid}/rollback/preview", json={"run_id": out["run_id"]}).json()
    rb = client.post(f"/api/scenarios/{sid}/rollback", json={"run_id": out["run_id"], "operation_token": pv["operation_token"],
                                                             "approved_by": "t", "acknowledge": True})
    assert rb.status_code == 200, rb.text
    w = client.get(f"/api/scenarios/{sid}/workspace").json()
    assert w["status"] == "ROLLED_BACK" and w["simulation"] is None and w["approval"] is None
    assert client.get(f"/api/scenarios/{sid}/graph?stage=rolled_back").json()["available"]
    r = reset_lab(client)
    assert r["baseline_verified"] and r["archived_run"]["archived_run"] == out["run_id"]
    assert client.get("/api/scenarios/active").json()["active"] is None
    assert client.get(f"/api/scenarios/{sid}/graph?stage=reset&run_id={out['run_id']}").json()["available"]
    rep = client.get(f"/api/scenarios/{sid}/report?run_id={out['run_id']}").json()
    assert rep["immutable"] is True and len(rep["section_order"]) == 15
    assert rep["final"] is True and rep["sections"]["run_lifecycle"]["archived"] is True and rep["sections"]["run_lifecycle"]["active"] is False
    assert client.get(f"/api/scenarios/{sid}/report?run_id={out['run_id']}").json()["content_digest"] == rep["content_digest"]


# ---------------------------------------------------------------------------------------------- 12. evidence
def test_unclassified_events_have_no_workflow(client):
    client.post("/api/events/replay", json={"dataset": "normal"})
    ev = client.get(f"/api/scenarios/{IDS[0]}/evidence").json()
    assert ev["run_id"] is None and ev["unclassified_events"]
    rid = client.post(f"/api/scenarios/{IDS[0]}/run").json()["run_id"]
    ev = client.get(f"/api/scenarios/{IDS[0]}/evidence").json()
    assert ev["run_id"] == rid and ev["events"] and ev["incident"]["scenario_id"] == IDS[0]
    assert all(e["event_id"] not in {x["event_id"] for x in ev["events"]} for e in ev["unclassified_events"])
    assert [s["id"] for s in client.get("/api/scenarios").json()] == IDS  # still exactly four workspaces


def test_report_html_has_fifteen_sections(client):
    flow(client, IDS[1])
    html = client.get(f"/api/scenarios/{IDS[1]}/report?format=html").text
    assert html.count("<h2>") == 15 and "SIMULATED" in html and "<table>" in html
    assert "ACTIVE · run active" in html and "LIVE · run active" not in html
