from datetime import datetime, timedelta, timezone

from app.core.attack_analysis import analyze
from app.core.changes import apply_ops
from app.core.twin import build_graph
from app.schemas import ChangeOp, IamBinding
from helpers import scenario_env, session


def test_baseline_has_no_critical_exposure_for_reports(fixture_env):
    env, _ = fixture_env
    r = analyze(build_graph(env), ["reports"])
    assert r["reachable_critical"] == []


def test_direct_storage_reachability(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 1)), ["reports"])
    assert r["reachable_critical"] == ["sensitive-bucket"]
    assert r["paths"][0]["nodes"] == ["reports", "sensitive-bucket"]


def test_indirect_impersonation_reachability(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 2)), ["reports"])
    assert r["reachable_critical"] == ["firestore-db"]
    assert ["reports", "analytics", "firestore-db"] in [p["nodes"] for p in r["paths"]]


def test_cloud_run_mediated_exposure(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 3)), ["reports"])
    assert sorted(r["reachable_critical"]) == ["firestore-db", "sensitive-bucket"]
    assert all(p["nodes"][1] == "document-service" for p in r["paths"])


def test_graph_cycles_terminate(fixture_env):
    env, lab = fixture_env
    env2 = scenario_env(env, lab, 2)
    env2.identity("analytics").iam_policy.bindings.append(
        IamBinding(role="roles/iam.serviceAccountTokenCreator", members=[lab.member("analytics")])
    )
    r = analyze(build_graph(env2), ["reports"])
    assert r["reachable_critical"] == ["firestore-db"]


def test_disabled_service_account_not_traversed(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    e = apply_ops(e, [ChangeOp(op="set_service_account_enabled", target="reports", target_type="service_account", enabled=False)])
    r = analyze(build_graph(e), ["reports"])
    assert r["reachable_critical"] == [] and r["start_nodes"][0]["usable"] is False


def test_known_impersonation_session_is_starting_identity(fixture_env):
    env, _ = fixture_env
    now = datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
    s = session(issued=now - timedelta(minutes=5))
    s.expires_at = now + timedelta(hours=1)
    r = analyze(build_graph(env, [s], now), ["reports", "session:sess1"], now=now)
    assert r["reachable_critical"] == ["firestore-db"]
    s.expires_at = now - timedelta(seconds=1)
    r2 = analyze(build_graph(env, [s], now), ["reports", "session:sess1"], now=now)
    assert r2["reachable_critical"] == []


def test_service_dependency_edges_not_traversed(fixture_env):
    env, _ = fixture_env
    r = analyze(build_graph(env), ["reporting-service"])
    assert r["reachable_critical"] == []
