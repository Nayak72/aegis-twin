"""Corrective-phase regressions: historical workspaces, legacy bypasses, revision binding, attribution, reset sessions,
graph-diff semantics, snapshots, failure recovery, report immutability, full consecutive workflow."""
import json

import pytest
from test_scenario_workspace import IDS, flow


def _approve(client, sid, out, strategy=None):
    st = out["strategies"]
    return client.post(f"/api/scenarios/{sid}/approve", json={"run_id": out["run_id"], "simulation_id": st["simulation_id"],
                       "strategy_id": strategy or st["recommendation"]["strategy_id"], "approved_by": "t", "acknowledge": True})


def _inject_followup_evidence(run_id, incident_id):
    """Simulate a material change to the run's threat evidence (a new supporting event attributed to the run)."""
    from app.database import session_scope
    from app.models import IncidentRow

    with session_scope() as db:
        inc = db.get(IncidentRow, incident_id)
        ev = json.loads(inc.evidence_json)
        ev["supporting_event_ids"] = ev.get("supporting_event_ids", []) + ["late-event-1"]
        ev.setdefault("evidence", []).append({"rule": "R01", "category": "unexpected_identity_behavior", "event_id": "late-event-1",
                                              "description": "late follow-up evidence"})
        inc.evidence_json = json.dumps(ev)


# ------------------------------------------------------------------------------------------- audit defect 1
def test_historical_workspace_remains_readable(client):
    s1 = flow(client, IDS[0])
    client.post(f"/api/scenarios/{IDS[1]}/run")
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace", params={"run_id": s1["run_id"]}).json()
    assert w["run"] and w["run"]["run_id"] == s1["run_id"]
    assert w["historical"] is True and w["never_executed"] is False and w["active"] is False
    assert w["last_completed_status"] == "VERIFIED"
    assert w["analysis"] and w["simulation"] and w["verification"]
    assert w["execution_eligibility"]["mutations_allowed"] is False
    g = client.get(f"/api/scenarios/{IDS[0]}/graph?stage=attack&run_id={s1['run_id']}").json()
    assert g["available"] and g["run_id"] == s1["run_id"] and not g.get("preview")
    assert client.get(f"/api/scenarios/{IDS[0]}/graph?stage=actual&run_id={s1['run_id']}").json()["available"]
    assert client.get(f"/api/scenarios/{IDS[0]}/strategies?run_id={s1['run_id']}").json()["simulation_id"] == s1["strategies"]["simulation_id"]
    assert client.post(f"/api/scenarios/{IDS[0]}/analyze", json={}).status_code == 409
    assert client.get("/api/scenarios/active").json()["active"]["scenario_id"] == IDS[1]


# ------------------------------------------------------------------------------------------- audit defect 2
def test_legacy_routes_cannot_touch_archived_runs(client):
    s1 = flow(client, IDS[0], execute=False)
    iid = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()["incident"]["id"]
    client.post(f"/api/scenarios/{IDS[2]}/run")  # archives S1
    for path, body in (("analyze", None), ("simulate", None), ("verify", {}),
                       ("approve", {"strategy_id": s1["strategies"]["recommendation"]["strategy_id"], "approved_by": "t", "acknowledge": True})):
        r = client.post(f"/api/incidents/{iid}/{path}", json=body)
        assert r.status_code == 409, (path, r.text)
    assert client.post(f"/api/incidents/{iid}/close").status_code == 409


def test_legacy_routes_reject_unscoped_incidents_by_default(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app

    settings.legacy_incident_workflow = False
    with TestClient(create_app(settings), headers={"X-AegisTwin-Client": "t"}) as c:
        iid = c.post("/api/events/replay", json={"dataset": "scenario_1"}).json()["incidents_created"][0]
        r = c.post(f"/api/incidents/{iid}/analyze")
        assert r.status_code == 409 and r.json()["error"]["code"] == "no_scenario_workflow"


# ------------------------------------------------------------------------------------------- audit defect 3
def test_old_simulation_not_approvable_after_evidence_change(client):
    out = flow(client, IDS[0], execute=False)
    iid = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()["incident"]["id"]
    _inject_followup_evidence(out["run_id"], iid)
    r = _approve(client, IDS[0], out)
    assert r.status_code == 409 and r.json()["error"]["code"] == "stale_simulation", r.text
    v = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()["simulation"]["validity"]
    assert v["valid"] is False and "evidence_changed" in v["stale_reasons"]


def test_evidence_change_after_approval_blocks_execution_and_persists(client):
    out = flow(client, IDS[0], execute=False)
    ap = _approve(client, IDS[0], out).json()
    iid = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()["incident"]["id"]
    _inject_followup_evidence(out["run_id"], iid)
    r = client.post(f"/api/scenarios/{IDS[0]}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"], "binding": ap["binding"]})
    assert r.status_code == 409
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["approval"] is None or w["approval"]["valid"] is False  # invalidation committed despite the conflict
    from app.database import session_scope
    from app.models import ActionRow

    with session_scope() as db:
        assert db.get(ActionRow, ap["id"]).approval_status == "SUPERSEDED"


# ------------------------------------------------------------------------------------------- full consecutive workflow
EXPECTED = {  # independently measured fixture results (critical before, after, R, predicted D, verified D)
    "excessive_storage_access": (1, 0, 1.0, 0.0, 0.0),
    "risky_service_account_impersonation": (1, 0, 1.0, 0.0, 0.0),
    "unauthorized_cloud_run_invocation": (2, 0, 1.0, 0.0, 0.0),
    "abnormal_data_collection": (2, 0, 1.0, 0.8, 0.8),
}


def test_full_consecutive_workflow_preserves_measured_results(client):
    for sid in IDS:  # no manual resets in between
        out = flow(client, sid)
        rec = next(r for r in out["strategies"]["strategy_results"] if r["recommended"])
        v = out["verification"]
        got = (len(rec["critical_before"]), len(v["result"]["critical_assets_still_reachable"]), rec["risk_reduction"],
               rec["disruption"], v["actual_disruption"])
        assert got == pytest.approx(EXPECTED[sid]), (sid, got)
        assert v["security_status"] == "PASS"
        rep = client.get(f"/api/scenarios/{sid}/report").json()
        assert len(rep["section_order"]) == 15
    hist = {s["id"]: s for s in client.get("/api/scenarios").json()}
    assert [hist[i]["workspace_state"] for i in IDS] == ["historical", "historical", "historical", "active"]
    assert all(hist[i]["last_completed_status"] == "VERIFIED" for i in IDS)


# ------------------------------------------------------------------------------------------- delayed evidence
def test_delayed_evidence_goes_to_its_own_run_not_the_active_one(client):
    from app.services import incident_service as inc
    from app.services.runtime import get_runtime
    from app.services.scenario_service import render_dataset

    s1 = flow(client, IDS[0])
    s2 = client.post(f"/api/scenarios/{IDS[1]}/run").json()
    rep_before = client.get(f"/api/scenarios/{IDS[0]}/report?run_id={s1['run_id']}").json()
    rt = get_runtime()
    records, _ = render_dataset(rt, "scenario_1", s1["run_id"])  # late CloudTrail delivery of S1's exercise
    for r in records:
        r["insertId"] = r["insertId"] + "-late"
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import normalize
    late_ids = {normalize(r, rt.lab, utcnow(), "fixture")["event_id"] for r in records}
    inc.ingest_records(rt, records, "fixture")
    ev2 = client.get(f"/api/scenarios/{IDS[1]}/evidence").json()
    assert ev2["run_id"] == s2["run_id"] and not any(e["event_id"] in late_ids for e in ev2["events"])
    ev1 = client.get(f"/api/scenarios/{IDS[0]}/evidence?run_id={s1['run_id']}").json()
    assert any(e["event_id"] in late_ids for e in ev1["events"]) and ev1["late_evidence"]
    rep_after = client.get(f"/api/scenarios/{IDS[0]}/report?run_id={s1['run_id']}").json()
    assert rep_after["content_digest"] == rep_before["content_digest"] and rep_after["supplements"]


# ------------------------------------------------------------------------------------------- follow-up evidence
def test_followup_session_evidence_changes_threat_context_and_stales_simulation(client):
    from app.database import session_scope
    from app.models import IncidentRow

    out = flow(client, IDS[1], execute=False)  # risky role assumption: carries a controlled role session
    w = client.get(f"/api/scenarios/{IDS[1]}/workspace").json()
    assert w["simulation"]["validity"]["valid"] is True
    with session_scope() as db:  # a follow-up detection of the same identity in the same run, with a new session
        primary = db.get(IncidentRow, w["incident"]["id"])
        ev = json.loads(primary.evidence_json)
        sess = dict(ev["sessions"][0])
        sess["id"] = sess.get("id", "s") + "-followup"
        follow = IncidentRow(title="Follow-up", scenario_id=IDS[1], run_id=out["run_id"], affected_identity=primary.affected_identity,
                             severity="High", severity_score=50, status="DETECTED", mode="fixture", detected_at=primary.detected_at,
                             evidence_json=json.dumps({"supporting_event_ids": ["fu-1"], "evidence": [{"rule": "R02", "event_id": "fu-1"}],
                                                       "sessions": [sess]}), mitre_json="[]", analysis_json="{}")
        db.add(follow)
    v = client.get(f"/api/scenarios/{IDS[1]}/workspace").json()["simulation"]["validity"]
    assert v["stale"] and "evidence_changed" in v["stale_reasons"] and "session_context_changed" in v["stale_reasons"]
    assert _approve(client, IDS[1], out).status_code == 409


# ------------------------------------------------------------------------------------------- reset with live sessions
def test_reset_does_not_claim_baseline_while_known_session_is_dangerous(client, monkeypatch):
    from app.services.runtime import get_runtime

    flow(client, IDS[1], execute=False)  # S2: a controlled analytics-role session is known and still valid
    rt = get_runtime()
    real = rt.adapter.apply_changes

    def no_containment(ops, dry_run=False):  # disabling the session's service account fails
        kept = [o for o in ops if not (o.op == "set_service_account_enabled" and o.target == "analytics" and o.enabled is False)]
        return real(kept, dry_run) + [{"op": o.op, "target": o.target, "role": o.role, "member": o.member, "status": "failed", "error": "PermissionDenied"}
                                      for o in ops if o not in kept]
    monkeypatch.setattr(rt.adapter, "apply_changes", no_containment)
    p = client.post("/api/lab/reset/preview", json={}).json()
    assert p["known_sessions"] and any(o["op"] == "set_service_account_enabled" and o["target"] == "analytics" for o in p["operations"])
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["status"] == "INCOMPLETE" and r["baseline_verified"] is False
    assert r["known_sessions_contained"] != "PASS"
    assert client.get("/api/scenarios/active").json()["active"]["scenario_id"] == IDS[1]  # not archived on a failed reset
    assert client.get(f"/api/scenarios/{IDS[1]}/workspace").json()["recovery"]["required"] is True


def test_reset_with_containment_succeeds_and_keeps_containment(client):
    from conftest import reset_lab

    flow(client, IDS[1], execute=False)
    r = reset_lab(client)
    assert r["status"] == "SUCCEEDED" and r["known_sessions_contained"] == "PASS" and r["legitimate_services_verified"] == "PASS"
    assert any("retained" in w for w in r["warnings"])


# ------------------------------------------------------------------------------------------- failure recovery
def test_setup_exception_leaves_failed_run_with_recovery(client, monkeypatch):
    from app.services import scenario_service

    def boom(*a, **k):
        raise RuntimeError("simulated AWS API error")
    monkeypatch.setattr(scenario_service, "run", boom)
    with pytest.raises(RuntimeError):
        client.post(f"/api/scenarios/{IDS[0]}/run")
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["status"] == "FAILED" and w["recovery"]["required"] and w["active"] is True


def test_partial_remediation_is_failed_not_success(client, monkeypatch):
    from app.services.runtime import get_runtime

    out = flow(client, IDS[0], execute=False)
    ap = _approve(client, IDS[0], out).json()
    rt = get_runtime()
    monkeypatch.setattr(rt.adapter, "apply_changes", lambda ops, dry_run=False: [{"op": o.op, "target": o.target, "status": "failed", "error": "Throttling"} for o in ops])
    r = client.post(f"/api/scenarios/{IDS[0]}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"], "binding": ap["binding"]}).json()
    assert r["status"] == "FAILED" and r["run_status"] == "FAILED"
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["recovery"]["required"] and w["status"] != "REMEDIATED"


def test_startup_reconciles_interrupted_runs(client):
    from app.database import session_scope
    from app.models import ScenarioRunRow
    from app.services.runtime import get_runtime
    from app.services.scenario_workspace import reconcile_unfinished

    out = flow(client, IDS[0], execute=False)
    with session_scope() as db:
        db.query(ScenarioRunRow).filter(ScenarioRunRow.run_id == out["run_id"]).update({"status": "REMEDIATING"})
    assert reconcile_unfinished(get_runtime()) == [out["run_id"]]
    w = client.get(f"/api/scenarios/{IDS[0]}/workspace").json()
    assert w["status"] == "FAILED" and "outcome is unknown" in w["recovery"]["reason"]


# ------------------------------------------------------------------------------------------- report immutability
def test_archived_report_is_immutable(client):
    s1 = flow(client, IDS[0])
    client.post(f"/api/scenarios/{IDS[2]}/run")
    a = client.get(f"/api/scenarios/{IDS[0]}/report?run_id={s1['run_id']}").json()
    flow(client, IDS[3])
    b = client.get(f"/api/scenarios/{IDS[0]}/report?run_id={s1['run_id']}").json()
    assert a["immutable"] and a["content_digest"] == b["content_digest"] and a["sections"] == b["sections"]


# ------------------------------------------------------------------------------------------- graph diff semantics
def _g(nodes, edges):
    return {"nodes": [{"data": n} for n in nodes], "edges": [{"data": e} for e in edges]}


def _edge(s, t, typ="CAN_READ", status="allow"):
    return {"id": f"{s}|{typ}|{t}", "source": s, "target": t, "type": typ, "status": status, "attack_edge": True, "actions": ["storage.objects.get"]}


@pytest.mark.parametrize("ops,after_nodes,discovery,expect", [
    ([{"op": "remove_iam_binding_member", "target": "b", "role": "roles/storage.objectViewer", "member": "serviceAccount:u@example.com"}], None, True, "REMOVED"),
    ([{"op": "set_service_account_enabled", "target": "u", "enabled": False}], None, True, "BLOCKED"),
    ([{"op": "remove_iam_binding_member", "target": "other", "role": "roles/run.invoker", "member": "serviceAccount:other@example.com"}], None, True, "PERMISSION_CHANGED"),
    ([], [{"id": "u", "type": "ROLE_SESSION", "status": "expired"}, {"id": "b", "type": "S3_BUCKET"}], True, "SESSION_EXPIRED"),
    ([], None, False, "UNKNOWN"),
    ([], [{"id": "u", "type": "IAM_USER"}], True, "RESOURCE_UNAVAILABLE"),
    ([], None, True, "PERMISSION_CHANGED"),
])
def test_graph_diff_change_causes(ops, after_nodes, discovery, expect):
    from app.core.graph_diff import diff_overlay, graph_diff

    nodes = [{"id": "u", "type": "IAM_USER"}, {"id": "b", "type": "S3_BUCKET", "critical": True, "exposed": True}]
    before = _g(nodes, [_edge("u", "b")])
    after = _g(after_nodes or [{"id": "u", "type": "IAM_USER"}, {"id": "b", "type": "S3_BUCKET", "critical": True}], [])
    d = graph_diff(before, after, ops=ops, discovery_complete=discovery)
    rc = d["relationship_changes"][0]
    assert rc["change_type"] == expect and rc["traversable_before"] is True and rc["traversable_after"] is False
    assert (rc["supporting_operation"] is not None) == (expect in ("REMOVED", "BLOCKED"))
    if not discovery:
        assert rc["change_type"] == "UNKNOWN"  # incomplete discovery is considered before any other cause
    b_change = next(n for n in d["node_changes"] if n["id"] == "b")["exposure"]
    # Incomplete discovery can never establish that an exposed asset is no longer reachable.
    assert b_change == ("unknown" if not discovery else "no_longer_reachable")
    ov = diff_overlay(before, after, d)
    assert all(not n["data"].get("exposed") for n in ov["nodes"] if n["data"].get("tombstone"))


def test_disabled_service_account_is_blocked_only_with_the_disable_operation():
    from app.core.graph_diff import graph_diff

    before = _g([{"id": "u", "type": "IAM_USER", "credential_active": True}, {"id": "b", "type": "S3_BUCKET"}], [_edge("u", "b")])
    after = _g([{"id": "u", "type": "IAM_USER", "credential_active": False}, {"id": "b", "type": "S3_BUCKET"}], [_edge("u", "b")])
    with_op = graph_diff(before, after, ops=[{"op": "set_service_account_enabled", "target": "u", "enabled": False}])["relationship_changes"][0]
    without = graph_diff(before, after)["relationship_changes"][0]
    assert with_op["change_type"] == "BLOCKED" and without["change_type"] == "PERMISSION_CHANGED"


# ------------------------------------------------------------------------------------------- snapshot consistency
def test_graph_paths_and_metrics_come_from_one_snapshot(client):
    flow(client, IDS[1])
    for stage in ("attack", "actual"):
        g = client.get(f"/api/scenarios/{IDS[1]}/graph?stage={stage}").json()
        assert g["snapshot_id"] and g["analysis"] is not None
        exposed = sorted(n["data"]["id"] for n in g["graph"]["nodes"] if n["data"].get("exposed"))
        assert exposed == sorted(g["analysis"]["reachable_critical"])
        on_path = {e["data"]["id"] for e in g["graph"]["edges"] if e["data"]["on_path"]}
        from_paths = {f"{h['from']}|{t}|{h['to']}" for p in g["analysis"]["paths"] for h in p["hops"] for t in h["edge_types"]}
        assert on_path == from_paths
    actual = client.get(f"/api/scenarios/{IDS[1]}/graph?stage=actual").json()
    kinds = {r["change_type"] for r in actual["diff"]["relationship_changes"] if r["attack_edge"]}
    assert kinds and kinds <= {"BLOCKED", "REMOVED", "PERMISSION_CHANGED", "UNKNOWN", "ADDED"}


def test_approval_for_strategy_a_cannot_authorize_strategy_b(client):
    out = flow(client, IDS[0], execute=False)
    results = [r for r in out["strategies"]["strategy_results"] if r["execution_eligibility"]["eligible"]]
    a, b = results[0]["strategy_id"], results[1]["strategy_id"]
    ap = _approve(client, IDS[0], out, strategy=a).json()
    forged = {**ap["binding"], "strategy_id": b}
    r = client.post(f"/api/scenarios/{IDS[0]}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"], "binding": forged})
    assert r.status_code == 409 and r.json()["error"]["code"] == "binding_mismatch"


# ------------------------------------------------------------------------------------------- V3 uncertainty semantics
def test_incomplete_discovery_missing_resource_is_unknown_not_unavailable():
    from app.core.graph_diff import graph_diff

    before = _g([{"id": "u", "type": "IAM_USER"}, {"id": "b", "type": "S3_BUCKET", "critical": True, "exposed": True}], [_edge("u", "b")])
    after = _g([{"id": "u", "type": "IAM_USER"}], [])
    inc = graph_diff(before, after, discovery_complete=False)
    assert inc["relationship_changes"][0]["change_type"] == "UNKNOWN"
    assert next(n for n in inc["node_changes"] if n["id"] == "b")["exposure_after"] == "UNKNOWN"
    assert inc["exposure"]["unknown_after"] == ["b"] and inc["exposure"]["after"] == []
    confirmed = graph_diff(before, after, discovery_complete=True)
    assert confirmed["relationship_changes"][0]["change_type"] == "RESOURCE_UNAVAILABLE"


def test_unknown_authorization_after_containment_is_not_contained():
    from app.core.graph_diff import graph_diff

    nodes = [{"id": "u", "type": "IAM_USER"}, {"id": "b", "type": "S3_BUCKET", "critical": True, "exposed": True}]
    before = _g(nodes, [_edge("u", "b")])
    after = _g([nodes[0], {"id": "b", "type": "S3_BUCKET", "critical": True}], [_edge("u", "b", status="unknown")])
    d = graph_diff(before, after, before_analysis={"reachable_critical": ["b"], "unknown_critical": []},
                   after_analysis={"reachable_critical": [], "unknown_critical": ["b"]})
    assert d["relationship_changes"][0]["change_type"] == "UNKNOWN"
    assert next(n for n in d["node_changes"] if n["id"] == "b")["exposure"] == "unknown"


def test_removing_token_creator_does_not_claim_existing_token_revoked():
    from app.core.graph_diff import graph_diff

    remove = {"op": "remove_iam_binding_member", "target": "analytics", "role": "roles/iam.serviceAccountTokenCreator", "member": "serviceAccount:reports@example.com"}
    nodes = [{"id": "reports", "type": "SERVICE_ACCOUNT"}, {"id": "analytics", "type": "SERVICE_ACCOUNT"},
             {"id": "session:1", "type": "IMPERSONATION_SESSION", "target_service_account": "analytics"}, {"id": "t", "type": "FIRESTORE_DATABASE"}]
    token_edge = _edge("session:1", "t")
    before = _g(nodes, [_edge("reports", "analytics", "CAN_IMPERSONATE"), token_edge])
    d = graph_diff(before, _g(nodes, [token_edge]), ops=[remove])
    assert d["relationship_changes"][0]["change_type"] == "REMOVED"
    assert "session:1|CAN_READ|t" not in d["removed_edges"]


def test_actual_graph_is_observed_unless_security_verified(client, monkeypatch):
    from test_scenario_workspace import flow

    out = flow(client, IDS[0])
    g = client.get(f"/api/scenarios/{IDS[0]}/graph?stage=actual").json()
    assert out["verification"]["security_status"] == "PASS" and g["diff"]["evidence_quality"] == "verified"
    from app.database import session_scope
    from app.models import ScenarioSnapshotRow

    with session_scope() as db:
        snap = db.query(ScenarioSnapshotRow).filter(ScenarioSnapshotRow.stage == "actual").order_by(ScenarioSnapshotRow.id.desc()).first()
        d = json.loads(snap.details_json)
        d["security_status"] = "UNKNOWN"
        snap.details_json = json.dumps(d)
    g = client.get(f"/api/scenarios/{IDS[0]}/graph?stage=actual").json()
    assert g["diff"]["evidence_quality"] == "observed"
    exposed = [n for n in g["graph"]["nodes"] if n["data"].get("exposed")]
    assert len(exposed) == len(g["analysis"]["reachable_critical"])  # counts from the effective graph, never the overlay


def test_strategies_expose_original_and_current_revisions(client):
    from test_scenario_workspace import flow

    out = flow(client, IDS[1], execute=False)
    st = client.get(f"/api/scenarios/{IDS[1]}/strategies").json()
    assert st["simulation_evidence_revision"] == st["current_evidence_revision"]
    assert st["simulation_threat_context_revision"] == st["current_threat_context_revision"]
    iid = client.get(f"/api/scenarios/{IDS[1]}/workspace").json()["incident"]["id"]
    _inject_followup_evidence(out["run_id"], iid)
    st = client.get(f"/api/scenarios/{IDS[1]}/strategies").json()
    assert st["simulation_evidence_revision"] != st["current_evidence_revision"]
    assert {"evidence_changed", "threat_context_changed"} <= set(st["validity"]["stale_reasons"])
