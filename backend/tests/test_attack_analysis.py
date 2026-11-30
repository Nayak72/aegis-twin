from datetime import datetime, timedelta, timezone

from app.core.attack_analysis import analyze
from app.core.changes import apply_ops
from app.core.twin import build_graph
from app.schemas import ChangeOp, Policy
from helpers import scenario_env, session


def test_baseline_has_no_critical_exposure_for_reports_user(fixture_env):
    env, _ = fixture_env
    r = analyze(build_graph(env), ["lab-reports-user"])
    assert r["reachable_critical"] == []


def test_direct_reachability(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 1)), ["lab-reports-user"])
    assert r["reachable_critical"] == ["aegis-sensitive-data"]
    assert r["paths"][0]["nodes"] == ["lab-reports-user", "aegis-sensitive-data"]


def test_indirect_role_reachability(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 2)), ["lab-reports-user"])
    assert r["reachable_critical"] == ["aegis-customers"]
    assert ["lab-reports-user", "lab-analytics-role", "aegis-customers"] in [p["nodes"] for p in r["paths"]]


def test_lambda_mediated_exposure(fixture_env):
    env, lab = fixture_env
    r = analyze(build_graph(scenario_env(env, lab, 3)), ["lab-reports-user"])
    assert r["reachable_critical"] == ["aegis-customers", "aegis-sensitive-data"]
    assert all(p["nodes"][1] == "aegis-document-service" for p in r["paths"])


def test_graph_cycles_terminate(fixture_env):
    env, lab = fixture_env
    env2 = scenario_env(env, lab, 2)
    env2.identity("lab-analytics-role").policies.append(Policy(name="loop", document={"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}))
    env2.identity("lab-analytics-role").trust_policy["Statement"].append(
        {"Effect": "Allow", "Principal": {"AWS": env2.identity("lab-analytics-role").arn}, "Action": "sts:AssumeRole"})
    r = analyze(build_graph(env2), ["lab-reports-user"])
    assert r["reachable_critical"] == ["aegis-customers"]


def test_inactive_credential_not_traversed(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    e = apply_ops(e, [ChangeOp(op="set_access_key_status", target="lab-reports-user",
                               access_key_id=e.identity("lab-reports-user").access_keys[0].access_key_id, status="Inactive")])
    r = analyze(build_graph(e), ["lab-reports-user"])
    assert r["reachable_critical"] == [] and r["start_nodes"][0]["usable"] is False


def test_known_session_is_starting_identity(fixture_env):
    env, lab = fixture_env
    now = datetime(2026, 1, 1, 1, tzinfo=timezone.utc)
    s = session(issued=now - timedelta(minutes=5))
    s.expires_at = now + timedelta(hours=1)
    r = analyze(build_graph(env, [s], now), ["lab-reports-user", "session:sess1"], now=now)  # baseline user, but session exists
    assert r["reachable_critical"] == ["aegis-customers"]
    s.expires_at = now - timedelta(seconds=1)
    r2 = analyze(build_graph(env, [s], now), ["lab-reports-user", "session:sess1"], now=now)
    assert r2["reachable_critical"] == []


def test_service_dependency_edges_not_traversed(fixture_env):
    env, _ = fixture_env
    r = analyze(build_graph(env), ["document-service"])  # REQUIRES / RUNS_AS edges only
    assert r["reachable_critical"] == []
