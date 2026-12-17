"""External & public GCP principal exposure: outside accounts/allUsers as entry points."""
from app.core.twin import PUBLIC, build_graph, external_exposure
from app.schemas import DenyPolicy, DenyRule, IamBinding, IamCondition

EXT_MEMBER = "user:external-partner@example.com"


def test_baseline_has_no_external_exposure(fixture_env):
    env, _ = fixture_env
    assert external_exposure(build_graph(env))["entry_points"] == []


def test_external_impersonation_exposes_downstream_firestore(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.identity("analytics").iam_policy.bindings.append(
        IamBinding(role="roles/iam.serviceAccountTokenCreator", members=[EXT_MEMBER])
    )
    exp = external_exposure(build_graph(e))
    assert exp["entry_points"][0] == f"external:{EXT_MEMBER}"
    assert exp["reachable_critical"] == ["firestore-db"]


def test_unknown_cel_condition_is_unknown_not_safe(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    e.identity("analytics").iam_policy.bindings.append(
        IamBinding(
            role="roles/iam.serviceAccountTokenCreator",
            members=[EXT_MEMBER],
            condition=IamCondition(expression='request.auth.claims["hd"] == "example.com"'),
        )
    )
    exp = external_exposure(build_graph(e))
    assert exp["reachable_critical"] == [] and exp["unknown_critical"] == ["firestore-db"]


def test_public_bucket_grant_and_deny_policy_override(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    b = e.resource("sensitive-bucket")
    b.public_access_prevention = "inherited"
    b.iam_policy.bindings.append(IamBinding(role="roles/storage.objectViewer", members=["allUsers"]))
    exp = external_exposure(build_graph(e))
    assert exp["entry_points"][0] == PUBLIC and exp["reachable_critical"] == ["sensitive-bucket"]

    e.deny_policies.append(
        DenyPolicy(
            name="deny-public-gcs",
            attachment_point=f"cloudresourcemanager.googleapis.com/projects/{e.project_number}",
            rules=[
                DenyRule(
                    id="block-all",
                    denied_principals=["principalSet://goog/public:all"],
                    denied_permissions=["storage.googleapis.com/objects.get"],
                )
            ],
        )
    )
    assert external_exposure(build_graph(e))["reachable_critical"] == []


def test_external_grant_on_report_bucket(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    b = e.resource("report-bucket")
    b.iam_policy.bindings.append(IamBinding(role="roles/storage.objectViewer", members=[EXT_MEMBER]))
    g = build_graph(e)
    assert any(t == "report-bucket" for _, t in g.out_edges(f"external:{EXT_MEMBER}"))
    assert external_exposure(g)["reachable_critical"] == []


def test_cloud_run_invoker_external_exposes_data(fixture_env):
    env, _ = fixture_env
    e = env.model_copy(deep=True)
    svc = e.resource("document-service")
    svc.iam_policy.bindings.append(IamBinding(role="roles/run.invoker", members=[EXT_MEMBER]))
    exp = external_exposure(build_graph(e))
    assert sorted(exp["reachable_critical"]) == ["firestore-db", "sensitive-bucket"]


def test_environment_api_reports_exposure(client):
    assert client.get("/api/environment").json()["external_exposure"]["entry_points"] == []
