"""GCP hierarchy, guardrail visibility and monitoring regressions, without cloud access."""
from types import SimpleNamespace

import pytest

from app.core.permissions import ALLOW, DENY, UNKNOWN, authorize
from app.schemas import DenyPolicy, DenyRule, IamCondition, PrincipalAccessBoundaryPolicy, PrincipalAccessBoundaryRule, ResourceHierarchyNode
from helpers import scenario_env


def _denial(env, *, condition=None, exceptions=None):
    principal = f"principal://iam.googleapis.com/{env.identity('reports').resource_name.lstrip('/')}"
    return DenyPolicy(name="ancestor-deny", attachment_point="cloudresourcemanager.googleapis.com/organizations/123",
                      rules=[DenyRule(denied_principals=[principal], exception_principals=exceptions or [],
                                      denied_permissions=["storage.googleapis.com/objects.get"], denial_condition=condition)])


def test_ancestor_deny_overrides_an_allowed_bucket_binding(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == ALLOW
    env.hierarchy.insert(0, ResourceHierarchyNode(level_type="organization", resource_name="organizations/123",
                                                   deny_policies=[_denial(env)]))
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == DENY


def test_deny_exception_preserves_existing_allow(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    principal = f"principal://iam.googleapis.com/{env.identity('reports').resource_name.lstrip('/')}"
    env.deny_policies.append(_denial(env, exceptions=[principal]))
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == ALLOW


def test_unsupported_deny_condition_preserves_unknown(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    env.deny_policies.append(_denial(env, condition=IamCondition(expression='destination.ip == "10.0.0.1"')))
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN


def test_principal_boundary_limits_resource_scope(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    env.pab_policies.append(PrincipalAccessBoundaryPolicy(
        name="pab-reports", principal_set="test", applicable_members=[lab.member("reports")],
        rules=[PrincipalAccessBoundaryRule(resources=[env.resource("report-bucket").resource_name])]))
    assert authorize(env, "reports", "storage.objects.get", "report-bucket").decision == ALLOW
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == DENY


def test_multiple_principal_boundaries_are_additive(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    for name, resource in [("report-only", "report-bucket"), ("sensitive-only", "sensitive-bucket")]:
        env.pab_policies.append(PrincipalAccessBoundaryPolicy(
            name=name, principal_set="test", applicable_members=[lab.member("reports")],
            rules=[PrincipalAccessBoundaryRule(resources=[env.resource(resource).resource_name])]))
    result = authorize(env, "reports", "storage.objects.get", "sensitive-bucket")
    assert result.decision == ALLOW
    assert set(result.pab_policies_evaluated) == {"report-only", "sensitive-only"}


def test_incomplete_boundary_visibility_does_not_assume_denial(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    env.pab_policies.append(PrincipalAccessBoundaryPolicy(
        name="partial", principal_set="test", applicable_members=[lab.member("reports")],
        rules=[PrincipalAccessBoundaryRule(resources=[env.resource("report-bucket").resource_name])]))
    env.guardrail_visibility = "partial"
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN


def test_unrecognized_boundary_enforcement_version_is_unknown(fixture_env):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    env.pab_policies.append(PrincipalAccessBoundaryPolicy(
        name="future", principal_set="test", applicable_members=[lab.member("reports")], enforcement_version="99",
        rules=[PrincipalAccessBoundaryRule(resources=[env.resource("sensitive-bucket").resource_name])]))
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN


@pytest.mark.parametrize("level", ["folder", "organization"])
def test_unreadable_ancestor_keeps_authorization_unknown(fixture_env, level):
    env, lab = fixture_env
    env = scenario_env(env, lab, 1)
    env.hierarchy.insert(0, ResourceHierarchyNode(level_type=level, resource_name=f"{level}s/123",
                                                   iam_readable=False, deny_readable=False, ancestry_complete=False))
    assert authorize(env, "reports", "storage.objects.get", "sensitive-bucket").decision == UNKNOWN


@pytest.mark.parametrize(("sink_ok", "subscription_ok", "expected"), [
    (True, True, "HEALTHY"), (False, True, "DEGRADED"), (True, False, "DEGRADED"),
])
def test_monitoring_reports_missing_sink_or_subscription(tmp_path, sink_ok, subscription_ok, expected):
    from app.adapters.gcp_events import monitoring_health
    from test_phase7_mocked_gcp_e2e import _gcp_settings

    class Sink:
        destination = "pubsub.googleapis.com/projects/lab/topics/audit"
        writer_identity = "serviceAccount:sink@example.com"
        def reload(self):
            if not sink_ok:
                raise PermissionError("sink unavailable")

    class Logging:
        def sink(self, name): return Sink()

    class Subscriber:
        def get_subscription(self, **kwargs):
            if not subscription_ok:
                raise PermissionError("subscription unavailable")
            return SimpleNamespace(topic="projects/lab/topics/audit")

    result = monitoring_health(_gcp_settings(tmp_path), logging_client=Logging(), subscriber_client=Subscriber(),
                               subscription_path="projects/lab/subscriptions/audit", detailed=True)
    assert result["status"] == expected
    assert result["sink_configured"] is sink_ok and result["subscription_ready"] is subscription_ok
