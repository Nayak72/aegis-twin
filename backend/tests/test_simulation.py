from datetime import datetime, timezone

import pytest

from app.core import scoring
from app.core.changes import environment_revision
from app.core.simulator import IncidentContext, run_simulation
from helpers import scenario_env, session

NOW = datetime(2026, 11, 30, 12, tzinfo=timezone.utc)


def sim(env, lab, affected="reports", sessions=None):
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
    assert r["RESTORE_IAM_BINDINGS:document-service"]["services_preserved"] == ["Document Service", "Reporting Service"]
    assert "Reporting Service" in r["DISABLE_SERVICE_ACCOUNT:reports"]["services_affected"]


def test_policy_restoration_removes_storage_permissions(fixture_env):
    env, lab = fixture_env
    s = by_id(sim(scenario_env(env, lab, 1), lab))["RESTORE_IAM_BINDINGS:sensitive-bucket"]
    assert s["critical_after"] == [] and s["risk_reduction"] == 1.0 and s["disruption"] == 0.0
    assert s["planned_changes"][0]["op"] == "remove_iam_binding_member"


def test_invalid_strategy_inapplicable(fixture_env):
    env, lab = fixture_env
    r = by_id(sim(env, lab, "document-caller"))
    assert r["DISABLE_SERVICE_ACCOUNT:document-caller"]["applicable"] is True
    assert r["REMOVE_IAM_ACCESS:document-caller"]["complete_containment"] is True


def test_impersonation_session_requires_sa_disablement(fixture_env):
    env, lab = fixture_env
    r = sim(scenario_env(env, lab, 2), lab, sessions=[session(issued=datetime(2026, 11, 30, 11, 50, tzinfo=timezone.utc))])
    s = by_id(r)
    assert s["RESTORE_IAM_BINDINGS:analytics"]["critical_after"] == ["firestore-db"]  # token survives!
    assert s["DISABLE_SERVICE_ACCOUNT:analytics"]["complete_containment"] is True
    assert r["recommendation"]["strategy_id"] == "DISABLE_SERVICE_ACCOUNT:analytics"


def test_scenario4_requires_80pct_disruption(fixture_env):
    env, lab = fixture_env
    r = sim(env, lab, "document-caller")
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
    r = sim(env, lab)
    assert r["recommendation"]["strategy_id"] is None
    assert all(s["risk_reduction"] is None for s in r["strategies"] if s["applicable"])
