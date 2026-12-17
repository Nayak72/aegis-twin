from app.core.lab_model import approved_project_bindings, approved_resource_bindings, approved_sa_bindings
from app.core.permissions import ALLOW, DENY, UNKNOWN, authorize
from app.core.twin import build_graph
from app.schemas import DenyPolicy, DenyRule, IamBinding, IamCondition
from helpers import scenario_env


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


def test_fixture_environment_loads(fixture_env):
    env, _ = fixture_env
    assert len(env.identities) == 5 and len(env.resources) == 4
    assert {r.id for r in env.resources if r.critical} == {"sensitive-bucket", "firestore-db"}


def test_fixture_baseline_matches_approved_bindings(fixture_env):
    env, lab = fixture_env
    for ident in env.identities:
        got = {(b.role, tuple(sorted(b.members))) for b in (ident.iam_policy.bindings if ident.iam_policy else [])}
        want = {(b.role, tuple(sorted(b.members))) for b in approved_sa_bindings(lab, ident.id)}
        assert got == want
    for res in env.resources:
        got = {(b.role, tuple(sorted(b.members))) for b in (res.iam_policy.bindings if res.iam_policy else [])}
        want = {(b.role, tuple(sorted(b.members))) for b in approved_resource_bindings(lab, res.id)}
        assert got == want
    got_proj = {(b.role, tuple(sorted(b.members))) for b in (env.project_iam_policy.bindings if env.project_iam_policy else [])}
    want_proj = {(b.role, tuple(sorted(b.members))) for b in approved_project_bindings(lab)}
    assert got_proj == want_proj


def test_required_resources_become_nodes(fixture_env):
    env, _ = fixture_env
    g = build_graph(env)
    for nid in [
        "controller", "reports", "document", "analytics", "document-caller",
        "sensitive-bucket", "report-bucket", "firestore-db", "document-service",
        "reporting-service",
    ]:
        assert nid in g
    assert g.nodes["reporting-service"]["type"] == "APPLICATION_SERVICE"


def test_baseline_permission_edges(fixture_env):
    env, _ = fixture_env
    g = build_graph(env)
    assert "CAN_READ" in edge_types(g, "reports", "report-bucket")
    assert not edge_types(g, "reports", "sensitive-bucket")
    assert "CAN_INVOKE" in edge_types(g, "document-caller", "document-service")
    assert "EXPOSES_DATA" in edge_types(g, "document-service", "sensitive-bucket")
    assert "EXPOSES_DATA" in edge_types(g, "document-service", "firestore-db")
    assert "RUNS_AS" in edge_types(g, "document-service", "document")
    assert "REQUIRES" in edge_types(g, "reporting-service", "report-bucket")


def test_deny_policy_overrides_allow(fixture_env):
    env, lab = fixture_env
    e = scenario_env(env, lab, 1)
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == ALLOW
    e.deny_policies.append(
        DenyPolicy(
            name="deny-reports-gcs",
            attachment_point=f"cloudresourcemanager.googleapis.com/projects/{e.project_number}",
            rules=[
                DenyRule(
                    id="r1",
                    denied_principals=[f"principal://iam.googleapis.com/{e.identity('reports').resource_name.lstrip('/')}"],
                    denied_permissions=["storage.googleapis.com/objects.get"],
                )
            ],
        )
    )
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == DENY


def test_impersonation_requires_token_creator_and_enabled_target(fixture_env):
    env, lab = fixture_env
    assert "CAN_IMPERSONATE" not in edge_types(build_graph(env), "reports", "analytics")
    env2 = scenario_env(env, lab, 2)
    assert "CAN_IMPERSONATE" in edge_types(build_graph(env2), "reports", "analytics")
    env3 = env2.model_copy(deep=True)
    env3.identity("analytics").disabled = True
    assert "CAN_IMPERSONATE" not in edge_types(build_graph(env3), "reports", "analytics")


def test_cloud_run_invoke_does_not_grant_runtime_sa_impersonation(fixture_env):
    env, lab = fixture_env
    g = build_graph(scenario_env(env, lab, 3))
    assert "CAN_INVOKE" in edge_types(g, "reports", "document-service")
    assert not edge_types(g, "reports", "document")
    assert edge_types(g, "document-service", "document") == {"RUNS_AS"}


def test_unsupported_cel_condition_yields_unknown(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.resource("sensitive-bucket").iam_policy.bindings.append(
        IamBinding(
            role="roles/storage.objectViewer",
            members=[f"serviceAccount:{e.identity('reports').email}"],
            condition=IamCondition(expression='destination.ip == "10.0.0.1"'),
        )
    )
    assert authorize(e, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN
    g = build_graph(e)
    edges = [d for _, t, d in g.edges("reports", data=True) if t == "sensitive-bucket"]
    assert edges and edges[0]["status"] == "unknown"
