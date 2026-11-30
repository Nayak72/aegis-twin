from datetime import datetime, timezone

from app.core.lab_model import approved_policies
from app.core.permissions import ALLOW, DENY, UNKNOWN, evaluate
from app.core.twin import build_graph
from app.schemas import Policy
from helpers import scenario_env, session


def edge_types(g, u, v):
    return {d["type"] for _, t, d in g.edges(u, data=True) if t == v}


def test_fixture_environment_loads(fixture_env):
    env, lab = fixture_env
    assert len(env.identities) == 4 and len(env.resources) == 5
    assert {r.id for r in env.resources if r.critical} == {"aegis-sensitive-data", "aegis-customers"}


def test_fixture_baseline_matches_approved_templates(fixture_env):
    env, lab = fixture_env
    for ident in env.identities:
        assert {p.name: p.document for p in ident.policies} == approved_policies(lab, ident.id)


def test_required_resources_become_nodes(fixture_env):
    env, _ = fixture_env
    g = build_graph(env)
    for nid in ["lab-reports-user", "lab-document-user", "lab-analytics-role", "lab-lambda-role", "aegis-sensitive-data",
                "aegis-report-assets", "aegis-customers", "aegis-document-service", "document-service", "reporting-service"]:
        assert nid in g
    assert g.nodes["document-service"]["type"] == "APPLICATION_SERVICE"


def test_baseline_permission_edges(fixture_env):
    env, _ = fixture_env
    g = build_graph(env)
    assert "CAN_READ" in edge_types(g, "lab-reports-user", "aegis-report-assets")
    assert not edge_types(g, "lab-reports-user", "aegis-sensitive-data")
    assert "CAN_INVOKE" in edge_types(g, "lab-document-user", "aegis-document-service")
    assert "EXPOSES_DATA" in edge_types(g, "aegis-document-service", "aegis-sensitive-data")
    assert "RUNS_AS" in edge_types(g, "aegis-document-service", "lab-lambda-role")
    assert "REQUIRES" in edge_types(g, "document-service", "aegis-document-service")


def test_explicit_deny_overrides_allow():
    allow = Policy(name="a", document={"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]})
    deny = Policy(name="d", document={"Statement": [{"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]})
    assert evaluate([allow], "s3:GetObject", "arn:aws:s3:::b/k").result == ALLOW
    assert evaluate([allow, deny], "s3:GetObject", "arn:aws:s3:::b/k").result == DENY


def test_role_assumption_requires_permission_and_trust(fixture_env):
    env, lab = fixture_env
    assert "CAN_ASSUME" not in edge_types(build_graph(env), "lab-reports-user", "lab-analytics-role")
    env2 = scenario_env(env, lab, 2)
    assert "CAN_ASSUME" in edge_types(build_graph(env2), "lab-reports-user", "lab-analytics-role")
    # permission present but trust removed -> no edge
    env3 = env2.model_copy(deep=True)
    env3.identity("lab-analytics-role").trust_policy = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                                                                       "Action": "sts:AssumeRole"}]}
    assert "CAN_ASSUME" not in edge_types(build_graph(env3), "lab-reports-user", "lab-analytics-role")


def test_lambda_execution_role_not_assumable_by_users(fixture_env):
    env, lab = fixture_env
    env2 = env.model_copy(deep=True)
    env2.identity("lab-reports-user").policies.append(Policy(name="x", document={"Statement": [
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}))
    assert "CAN_ASSUME" not in edge_types(build_graph(env2), "lab-reports-user", "lab-lambda-role")


def test_lambda_invoke_does_not_grant_execution_role(fixture_env):
    env, lab = fixture_env
    g = build_graph(scenario_env(env, lab, 3))
    assert "CAN_INVOKE" in edge_types(g, "lab-reports-user", "aegis-document-service")
    assert not edge_types(g, "lab-reports-user", "lab-lambda-role")
    # RUNS_AS goes lambda -> role, which the attacker BFS does not traverse
    assert edge_types(g, "aegis-document-service", "lab-lambda-role") == {"RUNS_AS"}


def test_unsupported_policy_is_unknown_not_safe():
    p = Policy(name="c", document={"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*",
                                                  "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}]})
    assert evaluate([p], "s3:GetObject", "arn:aws:s3:::b/k").result == UNKNOWN
    n = Policy(name="n", document={"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]})
    assert evaluate([n], "s3:GetObject", "arn:aws:s3:::b/k").result == UNKNOWN


def test_unsupported_policy_flagged_in_graph(fixture_env):
    from app.core.permissions import unsupported_policy_warnings

    env, _ = fixture_env
    env2 = env.model_copy(deep=True)
    ident = env2.identity("lab-reports-user")
    ident.policies.append(Policy(name="cond", document={"Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                                                                        "Resource": "*", "Condition": {"Bool": {"x": "true"}}}]}))
    assert unsupported_policy_warnings(ident, env2.account_id)
    g = build_graph(env2)
    e = [d for _, t, d in g.edges("lab-reports-user", data=True) if t == "aegis-sensitive-data"]
    assert e and e[0]["status"] == "unknown"


def test_revoke_sessions_condition():
    from app.core.changes import revoke_sessions_statement

    t = datetime(2026, 6, 1, tzinfo=timezone.utc)
    p = Policy(name="r", document={"Statement": [revoke_sessions_statement(t),
                                                 {"Effect": "Allow", "Action": "dynamodb:GetItem", "Resource": "*"}]})
    old = {"token_issue_time": datetime(2026, 5, 1, tzinfo=timezone.utc)}
    assert evaluate([p], "dynamodb:GetItem", "arn:x", old).result == DENY
    assert evaluate([p], "dynamodb:GetItem", "arn:x", {}).result == ALLOW  # new session / long-term creds


def test_session_node_and_cytoscape(fixture_env):
    from app.core.twin import to_cytoscape

    env, lab = fixture_env
    g = build_graph(scenario_env(env, lab, 2), [session()])
    assert "session:sess1" in g
    cy = to_cytoscape(g)
    assert {"nodes", "edges"} <= set(cy) and all("source" in e["data"] for e in cy["edges"])
