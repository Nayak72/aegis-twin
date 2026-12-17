"""GCP evaluator edge cases (CEL conditions, Deny v2, PAB, standalone no-org), bucket reset & detection,
observed usage, rate thresholds, and Policy Troubleshooter checks."""
from datetime import datetime, timedelta, timezone

import pytest

from app.core.changes import environment_revision
from app.core.lab_model import approved_resource_bindings, utcnow
from app.core.permissions import ALLOW, DENY, UNKNOWN, authorize, evaluate_cel_condition
from app.core.twin import build_graph
from app.schemas import (
    ChangeOp,
    DenyPolicy,
    DenyRule,
    IamBinding,
    IamCondition,
    PrincipalAccessBoundaryPolicy,
    PrincipalAccessBoundaryRule,
)
from helpers import scenario_env

NOW = datetime.now(timezone.utc)


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


@pytest.mark.parametrize(
    "expr, ctx, want",
    [
        ('resource.name.startsWith("projects/_/buckets/sens")', {"resource_name": "projects/_/buckets/sens/objects/a"}, "TRUE"),
        ('resource.name.startsWith("projects/_/buckets/sens")', {"resource_name": "projects/_/buckets/other/objects/a"}, "FALSE"),
        ('resource.matchTag("env", "lab")', {"resource_tags": {"env": "lab"}}, "TRUE"),
        ('resource.matchTag("env", "lab")', {"resource_tags": {"env": "prod"}}, "FALSE"),
        ('request.time < timestamp("2099-01-01T00:00:00Z")', {"now": NOW}, "TRUE"),
        ('request.time < timestamp("2020-01-01T00:00:00Z")', {"now": NOW}, "FALSE"),
        ('request.auth.claims["email_verified"] == true', {}, "UNKNOWN"),
    ],
)
def test_cel_condition_evaluator(expr, ctx, want):
    res, _ = evaluate_cel_condition(
        IamCondition(expression=expr),
        resource_name=ctx.get("resource_name", "projects/_/buckets/b"),
        resource_tags=ctx.get("resource_tags"),
        now=ctx.get("now"),
    )
    assert res == want


def test_pab_restriction_yields_deny_or_unknown(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == ALLOW
    e.pab_policies.append(
        PrincipalAccessBoundaryPolicy(
            name="pab-reports-only-reports-bucket",
            principal_set=f"principal://{lab.project_id}/reports",
            applicable_members=[lab.member("reports")],
            rules=[PrincipalAccessBoundaryRule(resources=[e.resource("report-bucket").resource_name])],
        )
    )
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == DENY
    assert authorize(e, "reports", "storage.objects.get", "report-bucket").decision == ALLOW


def test_unreadable_deny_policies_surface_unknown(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    e.guardrail_visibility = "partial"
    res = authorize(e, "reports", "storage.objects.get", "sensitive-bucket")
    assert res.decision == UNKNOWN


def test_bucket_policy_restore_and_safety(fixture_env):
    from app.core.safety import SafetyError, validate_ops

    env, lab = fixture_env
    ok = ChangeOp(
        op="restore_iam_policy_bindings",
        target="sensitive-bucket",
        target_type="bucket",
        resource_name=env.resource("sensitive-bucket").resource_name,
        bindings=approved_resource_bindings(lab, "sensitive-bucket"),
    )
    assert validate_ops([ok], env, lab, "remediation")
    for bad in [
        ChangeOp(op="restore_iam_policy_bindings", target="other-project-bucket", target_type="bucket", bindings=[]),
        ChangeOp(op="add_iam_binding_member", target="sensitive-bucket", target_type="bucket", role="roles/owner", member="allUsers"),
    ]:
        with pytest.raises(SafetyError):
            validate_ops([bad], env, lab, "remediation")


def test_reset_restores_bucket_bindings(client):
    from app.services.runtime import get_runtime

    rt = get_runtime()
    e = scenario_env(rt.environment(fresh=True), rt.lab, 1)
    rt.adapter._save(e)
    p = client.post("/api/lab/reset/preview", json={}).json()
    assert any(o["target"] == "sensitive-bucket" for o in p["operations"])
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "t", "acknowledge": True}).json()
    assert r["baseline_verified"] is True


def test_rate_threshold_suggestions(client):
    from app.services.incident_service import ingest_records
    from app.services.runtime import get_runtime
    from app.services.scenario_service import render_dataset

    rt = get_runtime()
    t = next(r for r in render_dataset(rt, "normal")[0] if (r.get("jsonPayload") or {}).get("event") == "document_service.process")
    base = utcnow() - timedelta(hours=2)
    recs = []
    for i in range(24):
        r = dict(t, insertId=f"hist-{i}", timestamp=(base + timedelta(minutes=5 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        recs.append(r)
    ingest_records(rt, recs, "fixture")
    sug = {s["identity"]: s for s in client.get("/api/threat-rules/suggestions").json()["rate_thresholds"]}
    doc = sug["document-caller"]
    assert doc["observed_peak_per_window"] == 1 and doc["suggested_limit"] == 2 and "tightening" in doc["advice"]


def test_fixture_monitoring_and_oracle_are_explicitly_unavailable(client):
    assert client.get("/api/monitoring/health").json()["mode"] == "fixture"
    iid = client.post("/api/scenarios/excessive_storage_access/run").json()["incidents_created"][0]
    a = client.post(f"/api/incidents/{iid}/analyze").json()
    inc = client.get(f"/api/incidents/{iid}").json()
    assert inc["analysis"]["oracle"]["available"] is False
    assert a["analysis"]["reachable_critical"]


def test_environment_revision_ignores_warnings(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.warnings.append("informational note")
    assert environment_revision(e) == environment_revision(env)
