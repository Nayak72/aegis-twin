from types import SimpleNamespace

import pytest

from app.adapters.gcp_discovery import _discover_cloud_asset_ancestry, _role_definition_from_iam


def test_ancestry_preserves_unreadable_parent(monkeypatch):
    from google.cloud import resourcemanager_v3

    class Projects:
        def __init__(self, **_kwargs):
            pass

        def get_project(self, **_kwargs):
            return SimpleNamespace(name="projects/123", parent="folders/456")

    monkeypatch.setattr(resourcemanager_v3, "ProjectsClient", Projects)
    hierarchy, visibility = _discover_cloud_asset_ancestry(None, "test-project", [])
    assert [node.level_type for node in hierarchy] == ["folder", "project"]
    assert not hierarchy[0].iam_readable and not hierarchy[0].ancestry_complete
    assert visibility == "unknown"


def test_custom_role_discovery_preserves_permissions():
    class Iam:
        def get_role(self, **_kwargs):
            return SimpleNamespace(title="Lab role", included_permissions=["storage.objects.get"])

    roles = {}
    _role_definition_from_iam(Iam(), "projects/lab/roles/test", roles, [])
    assert roles["projects/lab/roles/test"].included_permissions == ["storage.objects.get"]


def test_unknown_guardrails_do_not_turn_known_allow_into_allow(fixture_env):
    from app.core.permissions import UNKNOWN, authorize

    env, _ = fixture_env
    env.guardrail_visibility = "unavailable"
    result = authorize(env, "reports", "storage.objects.get", "report-bucket")
    assert result.decision == UNKNOWN


def test_runtime_service_account_binding_is_protected(fixture_env):
    from app.core.safety import SafetyError, validate_ops
    from app.schemas import ChangeOp

    env, lab = fixture_env
    op = ChangeOp(op="remove_iam_binding_member", target="sensitive-bucket", target_type="bucket",
                  role="roles/storage.objectViewer", member=lab.member("document"))
    with pytest.raises(SafetyError, match="protected service account"):
        validate_ops([op], env, lab, "remediation")


def test_unconditional_removal_preserves_conditional_binding():
    from google.iam.v1 import policy_pb2
    from google.type import expr_pb2
    from app.adapters.gcp_remediation import _mutate_proto_bindings
    from app.schemas import ChangeOp

    member = "serviceAccount:test@lab.iam.gserviceaccount.com"
    policy = policy_pb2.Policy(bindings=[
        policy_pb2.Binding(role="roles/run.invoker", members=[member]),
        policy_pb2.Binding(role="roles/run.invoker", members=[member], condition=expr_pb2.Expr(expression="request.time < timestamp('2030-01-01T00:00:00Z')")),
    ])
    op = ChangeOp(op="remove_iam_binding_member", target="document-service", target_type="cloud_run",
                  role="roles/run.invoker", member=member)
    _mutate_proto_bindings(policy, op, {member})
    assert len(policy.bindings) == 1
    assert policy.bindings[0].condition.expression
