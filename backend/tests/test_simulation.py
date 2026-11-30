from datetime import datetime, timezone

import pytest

from app.core import scoring
from app.core.changes import environment_revision
from app.core.simulator import IncidentContext, run_simulation
from helpers import scenario_env, session

NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


def sim(env, lab, affected="lab-reports-user", sessions=None):
    return run_simulation(env, IncidentContext(1, affected, sessions or [], set(), NOW), lab)


def by_id(r):
    return {s["strategy_id"]: s for s in r["strategies"]}


def test_original_environment_unchanged(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 3)
    before = e.model_dump()
    rev = environment_revision(e)
    sim(e, lab)
    assert e.model_dump() == before and environment_revision(e) == rev


def test_strategies_independent(fixture_env):
    env, lab = fixture_env
    r = by_id(sim(scenario_env(env, lab, 3), lab))
    # disabling the key in one strategy must not leak into the restore strategy's copy
    assert r["RESTORE_APPROVED_POLICY:lab-reports-user"]["services_preserved"] == ["Document Service", "Reporting Service"]
    assert "Reporting Service" in r["DISABLE_LAB_ACCESS_KEY:lab-reports-user"]["services_affected"]


def test_policy_restoration_removes_permissions(fixture_env):
    env, lab = fixture_env
    s = by_id(sim(scenario_env(env, lab, 1), lab))["RESTORE_APPROVED_POLICY:lab-reports-user"]
    assert s["critical_after"] == [] and s["risk_reduction"] == 1.0 and s["disruption"] == 0.0
    assert s["planned_changes"][0]["op"] == "delete_inline_policy"


def test_targeted_deny_represented(fixture_env):
    env, lab = fixture_env
    s = by_id(sim(scenario_env(env, lab, 3), lab))["APPLY_TARGETED_DENY:lab-reports-user"]
    stmt = s["ops"][0]["document"]["Statement"][0]
    assert stmt["Effect"] == "Deny" and stmt["Action"] == ["lambda:InvokeFunction"]
    assert s["critical_after"] == []


def test_invalid_strategy_inapplicable(fixture_env):
    env, lab = fixture_env
    r = by_id(sim(env, lab, "lab-document-user"))
    assert r["RESTORE_APPROVED_POLICY:lab-document-user"]["applicable"] is False


def test_stop_clients_does_not_revoke_credentials(fixture_env):
    env, lab = fixture_env
    s = by_id(sim(scenario_env(env, lab, 3), lab))["STOP_APPLICATION_CLIENTS"]
    assert s["critical_after"] == ["aegis-customers", "aegis-sensitive-data"]
    assert s["disruption"] == 1.0 and s["recommended"] is False


def test_role_session_requires_combined_response(fixture_env):
    env, lab = fixture_env
    r = sim(scenario_env(env, lab, 2), lab, sessions=[session(issued=datetime(2026, 11, 30, 11, 50, tzinfo=timezone.utc))])
    s = by_id(r)
    assert s["RESTORE_APPROVED_POLICY:lab-reports-user"]["critical_after"] == ["aegis-customers"]  # session survives
    assert s["DISABLE_LAB_ACCESS_KEY:lab-reports-user"]["critical_after"] == ["aegis-customers"]
    assert s["APPLY_TARGETED_DENY:revoke-sessions"]["critical_after"] == ["aegis-customers"]  # new assumptions possible
    assert s["COMBINED:caller+revoke-sessions"]["complete_containment"] is True
    assert r["recommendation"]["strategy_id"] == "COMBINED:caller+revoke-sessions"


def test_scenario4_requires_disruption(fixture_env):
    env, lab = fixture_env
    r = sim(env, lab, "lab-document-user")
    rec = by_id(r)[r["recommendation"]["strategy_id"]]
    assert rec["complete_containment"] and rec["disruption"] == pytest.approx(0.8)


def test_scoring_formulas():
    assert scoring.risk_reduction(0, 0) is None
    assert scoring.risk_reduction(2, 1) == 0.5
    assert scoring.combined_score(1.0, 0.2) == pytest.approx(0.06)
    assert scoring.combined_score(None, 0.0) is None
    svc = [{"criticality": 8, "status": "FAIL"}, {"criticality": 2, "status": "PASS"}]
    assert scoring.disruption(svc) == pytest.approx(0.8)


def test_no_exposure_means_no_recommendation(fixture_env):
    env, lab = fixture_env
    r = sim(env, lab)  # baseline reports user reaches no critical asset
    assert r["recommendation"]["strategy_id"] is None
    assert all(s["risk_reduction"] is None for s in r["strategies"] if s["applicable"])
