"""The rehearsal model never changes discovery or accepts incomplete or wrong-scope data."""
import pytest

from app.adapters.rehearsal import RehearsalEnvironment
from app.core.changes import environment_revision
from app.schemas import ChangeOp
from helpers import scenario_ops
from conftest import ROOT
from test_v3_safety import _run, aws  # noqa: F401


def test_rehearsal_copies_discovery_and_preserves_uncertainty(fixture_env):
    discovered, lab = fixture_env
    discovered.mode = "aws"
    discovered.guardrail_visibility = "unavailable"
    discovered.advisories.append("Organization policy visibility unavailable")
    revision = environment_revision(discovered)
    rehearsal = RehearsalEnvironment(discovered, account_id=discovered.account_id, region=discovered.region)
    operations = scenario_ops(lab, 1)
    simulated = rehearsal.apply(operations)
    assert environment_revision(discovered) == revision == rehearsal.source_revision
    assert environment_revision(simulated) != revision
    assert simulated.guardrail_visibility == "unavailable"
    assert "Organization policy visibility unavailable" in simulated.advisories
    simulated.identities.clear()
    assert rehearsal.snapshot().identities
    prior = environment_revision(rehearsal.snapshot())
    operations[0].document["Statement"][0]["Effect"] = "Deny"
    assert environment_revision(rehearsal.snapshot()) == prior


def test_rehearsal_fails_closed_and_keeps_atomic_state(fixture_env):
    discovered, lab = fixture_env
    with pytest.raises(ValueError, match="AWS discovery"):
        RehearsalEnvironment(discovered, account_id=discovered.account_id, region=discovered.region)
    discovered.mode = "aws"
    with pytest.raises(ValueError, match="account or region"):
        RehearsalEnvironment(discovered, account_id="000000000000", region=discovered.region)
    discovered.discovery_complete = False
    with pytest.raises(ValueError, match="incomplete"):
        RehearsalEnvironment(discovered, account_id=discovered.account_id, region=discovered.region)
    discovered.discovery_complete = True
    rehearsal = RehearsalEnvironment(discovered, account_id=discovered.account_id, region=discovered.region)
    before = environment_revision(rehearsal.snapshot())
    invalid = ChangeOp(op="delete_inline_policy", target="not-a-lab-identity", policy_name="invalid")
    with pytest.raises(ValueError):
        rehearsal.apply(scenario_ops(lab, 1) + [invalid])
    assert environment_revision(rehearsal.snapshot()) == before


@pytest.mark.parametrize("scenario_id", ["excessive_s3_access", "risky_role_assumption",
                                         "unauthorized_lambda_permission", "abnormal_data_collection"])
def test_model_rehearsal_runs_four_scenarios_without_mutating_discovery(fixture_env, scenario_id):
    import json
    from app.services.rehearsal_engine import evaluate

    discovered, lab = fixture_env
    discovered.mode = "aws"
    revision = environment_revision(discovered)
    key_ids = [key.access_key_id for identity in discovered.identities for key in identity.access_keys]
    result = evaluate(discovered, lab, ROOT / "data" / "fixtures", scenario_id, known_sessions=[])
    assert environment_revision(discovered) == revision
    assert result["mode"] == "aws_rehearsal" and result["evidence_source"] == "rehearsal"
    snapshot = result["source_snapshot"]
    assert snapshot["revision"] == revision and snapshot["environment"]["account_id"] == lab.account_id
    assert snapshot["environment"]["guardrail_visibility"] == discovered.guardrail_visibility
    assert snapshot["environment"]["identities"] and snapshot["environment"]["resources"]
    assert all("access_key_id" not in key for identity in snapshot["environment"]["identities"] for key in identity["access_keys"])
    original_snapshot = json.dumps(snapshot, sort_keys=True)
    discovered.identities.clear()
    assert json.dumps(snapshot, sort_keys=True) == original_snapshot
    assert result["detection"]["scenario_id"] == scenario_id
    assert all(e["data_source"] == "rehearsal" for e in result["detection"]["timeline"])
    assert result["containment"]["status"] == "SIMULATED" and result["verification"]["actual_aws_verified"] is False
    assert result["configured"]["graph"]["nodes"] and result["resulting_graph"]["nodes"]
    chosen_strategy = next(s for s in result["simulation"]["strategies"] if s["strategy_id"] == result["containment"]["strategy_id"])
    assert chosen_strategy["graph_diff"]["counts"] and chosen_strategy["diff_overlay"]["nodes"]
    assert result["resulting_diff"]["counts"] and result["resulting_overlay"]["nodes"]
    assert all(key not in json.dumps(result, default=str) for key in key_ids if key)
    if scenario_id == "abnormal_data_collection":
        assert chosen_strategy["disruption"] == 0.8
        services = {service["id"]: service["status"] for service in result["verification"]["services"]}
        assert services == {"document-service": "FAIL", "reporting-service": "PASS"}


def test_model_rehearsal_does_not_claim_complete_security_with_unknown_guardrails(fixture_env):
    from app.services.rehearsal_engine import evaluate

    discovered, lab = fixture_env
    discovered.mode = "aws"
    discovered.guardrail_visibility = "unavailable"
    result = evaluate(discovered, lab, ROOT / "data" / "fixtures", "excessive_s3_access", known_sessions=[])
    assert result["verification"]["security_status"] == "UNKNOWN"
    assert result["verification"]["authorization_uncertainty"]
    assert result["verification"]["actual_aws_verified"] is False


def test_rehearsal_api_preserves_live_run_cache_and_adapter(aws, monkeypatch):  # noqa: F811
    import json
    from sqlalchemy import func, select
    from app.database import session_scope
    from app.models import EventRow, ScenarioRunRow
    from app.services.runtime import get_runtime

    client, adapter = aws
    active_response, _ = _run(client, "excessive_s3_access")
    assert active_response.status_code == 200, active_response.text
    active = client.get("/api/scenarios/active").json()["active"]
    rt = get_runtime()
    cached_revision = environment_revision(rt.environment())
    mutations_before = len(adapter.mutations)
    with session_scope() as db:
        counts_before = (db.scalar(select(func.count()).select_from(EventRow)), db.scalar(select(func.count()).select_from(ScenarioRunRow)))
    original_discover = adapter.discover
    def discover_aws_copy():
        env = original_discover()
        env.mode = "aws"
        return env
    monkeypatch.setattr(adapter, "discover", discover_aws_copy)
    rt.settings.dry_run = True
    scenarios = ["excessive_s3_access", "risky_role_assumption", "unauthorized_lambda_permission", "abnormal_data_collection"]
    results = []
    for index, scenario in enumerate(scenarios):
        body = {"idempotency_key": f"isolated-rehearsal-{index}"}
        response = client.post(f"/api/scenarios/{scenario}/rehearsal", json=body)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["mode"] == "aws_rehearsal" and result["verification"]["actual_aws_verified"] is False
        assert client.get(f"/api/scenarios/rehearsals/{result['rehearsal_id']}").json() == result
        html = client.get(f"/api/scenarios/rehearsals/{result['rehearsal_id']}?format=html")
        assert html.status_code == 200 and "SIMULATED AWS REHEARSAL" in html.text and "live verification" in html.text
        assert client.post(f"/api/scenarios/{scenario}/rehearsal", json=body).json() == result
        results.append(result)
    assert len(adapter.mutations) == mutations_before
    assert environment_revision(rt.environment()) == cached_revision
    assert client.get("/api/scenarios/active").json()["active"]["run_id"] == active["run_id"]
    with session_scope() as db:
        assert counts_before == (db.scalar(select(func.count()).select_from(EventRow)), db.scalar(select(func.count()).select_from(ScenarioRunRow)))
    key_ids = [key.access_key_id for identity in rt.environment().identities for key in identity.access_keys]
    assert all(key not in json.dumps(results) for key in key_ids if key)


def test_rehearsal_api_rejects_live_mode_without_changes(aws):  # noqa: F811
    client, adapter = aws
    response = client.post("/api/scenarios/excessive_s3_access/rehearsal", json={"idempotency_key": "reject-live-mode"})
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "rehearsal_mode_required"
    background = client.post("/api/scenarios/excessive_s3_access/rehearsal-async", json={"idempotency_key": "reject-live-async"})
    assert background.status_code == 409
    assert background.json()["error"]["code"] == "rehearsal_mode_required"
    assert not adapter.mutations


def test_background_rehearsal_is_recoverable_and_does_not_change_live_run(aws, monkeypatch):  # noqa: F811
    import threading
    import time
    from app.services.runtime import get_runtime

    client, adapter = aws
    active_response, _ = _run(client, "excessive_s3_access")
    assert active_response.status_code == 200
    live_run = active_response.json()["run_id"]
    mutation_count = len(adapter.mutations)
    rt = get_runtime()
    rt.settings.dry_run = True
    entered, release = threading.Event(), threading.Event()
    original = adapter.discover
    def paused_discover():
        entered.set()
        assert release.wait(10)
        env = original()
        env.mode = "aws"
        return env
    monkeypatch.setattr(adapter, "discover", paused_discover)
    body = {"idempotency_key": "async-rehearsal-key"}
    try:
        response = client.post("/api/scenarios/unauthorized_lambda_permission/rehearsal-async", json=body)
        assert response.status_code == 202
        workflow = response.json()
        assert workflow["status"] == "RUNNING" and workflow["mode"] == "aws_rehearsal"
        assert entered.wait(10)
        current = client.get("/api/scenarios/workflows/latest?mode=aws_rehearsal").json()["workflow"]
        assert current["workflow_id"] == workflow["workflow_id"]
        retry = client.post("/api/scenarios/unauthorized_lambda_permission/rehearsal-async", json=body)
        assert retry.status_code == 202 and retry.json()["workflow_id"] == workflow["workflow_id"]
    finally:
        release.set()
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        result = client.get(f"/api/scenarios/workflows/{workflow['workflow_id']}").json()
        if result["status"] != "RUNNING":
            break
        time.sleep(0.05)
    assert result["status"] == "COMPLETED", result
    history = client.get("/api/scenarios/unauthorized_lambda_permission/rehearsals").json()
    assert history[0]["rehearsal_id"] == result["rehearsal_id"]
    scoped = client.get("/api/scenarios/workflows/latest?mode=aws_rehearsal&scenario_id=unauthorized_lambda_permission").json()
    assert scoped["workflow"]["workflow_id"] == workflow["workflow_id"]
    other = client.get("/api/scenarios/workflows/latest?mode=aws_rehearsal&scenario_id=risky_role_assumption").json()
    assert other["workflow"] is None
    next_start = client.post("/api/scenarios/risky_role_assumption/rehearsal-async", json={"idempotency_key": "second-rehearsal"})
    assert next_start.status_code == 202
    next_id = next_start.json()["workflow_id"]
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        next_result = client.get(f"/api/scenarios/workflows/{next_id}").json()
        if next_result["status"] != "RUNNING":
            break
        time.sleep(0.05)
    assert next_result["status"] == "COMPLETED", next_result
    old = client.get("/api/scenarios/workflows/latest?mode=aws_rehearsal&scenario_id=unauthorized_lambda_permission").json()
    assert old["workflow"]["workflow_id"] == workflow["workflow_id"]
    assert client.get("/api/scenarios/active").json()["active"]["run_id"] == live_run
    assert len(adapter.mutations) == mutation_count
