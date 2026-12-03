"""Cross-account and public exposure: external principals as attacker entry points."""
from app.core.twin import PUBLIC, build_graph, external_exposure
from helpers import scenario_env

EXT = "999999999999"


def test_baseline_has_no_external_exposure(fixture_env):
    env, _ = fixture_env
    assert external_exposure(build_graph(env))["entry_points"] == []


def test_cross_account_trust_exposes_downstream_data(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    e.identity("lab-analytics-role").trust_policy["Statement"].append(
        {"Sid": "Partner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{EXT}:root"}, "Action": "sts:AssumeRole"})
    exp = external_exposure(build_graph(e))
    assert exp["entry_points"][0]["id"] == f"external:{EXT}"
    assert exp["reachable_critical"] == ["aegis-customers"]


def test_external_id_condition_is_unknown_not_safe(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.identity("lab-analytics-role").trust_policy["Statement"].append(
        {"Effect": "Allow", "Principal": {"AWS": EXT}, "Action": "sts:AssumeRole",
         "Condition": {"StringEquals": {"sts:ExternalId": "secret"}}})
    exp = external_exposure(build_graph(e))
    assert exp["reachable_critical"] == [] and exp["unknown_critical"] == ["aegis-customers"]


def test_public_bucket_grant_and_explicit_deny(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    b = e.resource("aegis-sensitive-data")
    b.resource_policy["Statement"].append({"Sid": "Public", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                           "Resource": f"{b.arn}/*"})
    exp = external_exposure(build_graph(e))
    assert exp["entry_points"][0]["id"] == PUBLIC and exp["reachable_critical"] == ["aegis-sensitive-data"]
    b.resource_policy["Statement"].append({"Sid": "NoPublic", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                           "Resource": f"{b.arn}/*"})
    assert external_exposure(build_graph(e))["reachable_critical"] == []


def test_account_id_grant_on_bucket(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    b = e.resource("aegis-report-assets")
    b.resource_policy["Statement"].append({"Sid": "Partner", "Effect": "Allow", "Principal": {"AWS": EXT}, "Action": "s3:GetObject",
                                           "Resource": f"{b.arn}/*"})
    g = build_graph(e)
    assert any(t == "aegis-report-assets" for _, t in g.out_edges(f"external:{EXT}"))
    assert external_exposure(g)["reachable_critical"] == []  # report bucket is not critical


def test_lambda_permission_to_other_account_exposes_data(fixture_env):
    env, lab = fixture_env
    e = env.model_copy(deep=True)
    fn = e.resource("aegis-document-service")
    fn.resource_policy = {"Statement": [{"Sid": "x", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{EXT}:root"},
                                         "Action": "lambda:InvokeFunction", "Resource": fn.arn}]}
    exp = external_exposure(build_graph(e))
    assert exp["reachable_critical"] == ["aegis-customers", "aegis-sensitive-data"]


def test_environment_api_reports_exposure(client):
    assert client.get("/api/environment").json()["external_exposure"]["entry_points"] == []
    _ = scenario_env
