"""Pydantic data models for Google Cloud Platform digital twin & universal workflow API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IdentityType = Literal["SERVICE_ACCOUNT"]
ResourceType = Literal["GCS_BUCKET", "FIRESTORE_DATABASE", "CLOUD_RUN_SERVICE"]
PermissionDecisionOutcome = Literal["ALLOW", "DENY", "UNKNOWN"]


class IamCondition(BaseModel):
    title: str = ""
    description: str = ""
    expression: str = ""


class IamBinding(BaseModel):
    role: str
    members: list[str] = Field(default_factory=list)
    condition: IamCondition | None = None
    resource_scope: str = ""


class IamPolicy(BaseModel):
    version: int = 3
    etag: str = ""
    bindings: list[IamBinding] = Field(default_factory=list)


class RoleDefinition(BaseModel):
    name: str
    title: str = ""
    included_permissions: list[str] = Field(default_factory=list)
    stage: str = "GA"
    custom: bool = False
    etag: str = ""


class DenyRule(BaseModel):
    denied_principals: list[str] = Field(default_factory=list)
    exception_principals: list[str] = Field(default_factory=list)
    denied_permissions: list[str] = Field(default_factory=list)
    exception_permissions: list[str] = Field(default_factory=list)
    denial_condition: IamCondition | None = None


class DenyPolicy(BaseModel):
    name: str
    display_name: str = ""
    attachment_point: str
    etag: str = ""
    rules: list[DenyRule] = Field(default_factory=list)


class PrincipalAccessBoundaryRule(BaseModel):
    resources: list[str] = Field(default_factory=list)
    effect: Literal["ALLOW"] = "ALLOW"


class PrincipalAccessBoundaryPolicy(BaseModel):
    name: str
    principal_set: str
    applicable_members: list[str] = Field(default_factory=list)
    rules: list[PrincipalAccessBoundaryRule] = Field(default_factory=list)
    enforcement_version: str = "2"


class OrgPolicyConstraint(BaseModel):
    constraint: str
    resource: str
    enforced: bool | None = None
    allowed_values: list[str] = Field(default_factory=list)
    denied_values: list[str] = Field(default_factory=list)


class ResourceHierarchyNode(BaseModel):
    """IAM/Deny policies attached at one ancestor node (organization, folder, or project)."""
    level_type: Literal["organization", "folder", "project"]
    resource_name: str
    display_name: str = ""
    iam_policy: IamPolicy | None = None
    deny_policies: list[DenyPolicy] = Field(default_factory=list)
    iam_readable: bool = True
    deny_readable: bool = True
    ancestry_complete: bool = True


class Identity(BaseModel):
    """GCP service account modeled in the digital twin."""
    id: str  # logical lab id: controller | reports | document | analytics | document-caller
    name: str  # short name, e.g. aegistwin-reports
    email: str  # full GCP service account email
    unique_id: str = ""
    type: IdentityType = "SERVICE_ACCOUNT"
    resource_name: str  # e.g. projects/<pid>/serviceAccounts/<email>
    disabled: bool = False
    iam_policy: IamPolicy | None = None  # resource-level IAM policy ON this SA (impersonation / actAs bindings)
    last_used: datetime | None = None
    protected: bool = False
    labels: dict[str, str] = Field(default_factory=dict)
    description: str = ""
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    warnings: list[str] = Field(default_factory=list)

    @property
    def member(self) -> str:
        return f"serviceAccount:{self.email}"

    @property
    def credential_active(self) -> bool:
        return not self.disabled


class Resource(BaseModel):
    """GCP resource modeled in the digital twin."""
    id: str  # logical id: sensitive-bucket | report-bucket | firestore-db | document-service
    name: str
    type: ResourceType
    resource_name: str  # full GCP resource name
    project_id: str = ""
    location: str = "us-central1"
    parent: str = ""
    criticality: int = 1
    critical: bool = False
    protected: bool = False
    monitoring: bool = False
    objects: list[str] = Field(default_factory=list)  # GCS synthetic objects
    collections: list[str] = Field(default_factory=list)  # Firestore synthetic collections
    runtime_service_account: str | None = None  # Cloud Run -> logical SA id (e.g. document)
    service_url: str | None = None
    ingress: str | None = None
    invoker_iam_checked: bool = True
    uniform_bucket_level_access: bool = True
    public_access_prevention: str = "enforced"
    returns_data_from: list[dict[str, Any]] = Field(default_factory=list)
    iam_policy: IamPolicy | None = None
    deny_policies: list[DenyPolicy] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    tags: dict[str, str] = Field(default_factory=dict)
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    warnings: list[str] = Field(default_factory=list)

    def probe_targets(self, prefix: str | None = None) -> list[str]:
        if self.type == "GCS_BUCKET":
            keys = [k for k in self.objects if not prefix or k.startswith(prefix)]
            return [f"gs://{self.name}/{k}" for k in keys] or [f"gs://{self.name}/*"]
        if self.type == "FIRESTORE_DATABASE":
            cols = list(self.collections or [])
            return [f"{self.resource_name}/documents/{c}" for c in cols] or [self.resource_name]
        return [self.resource_name]


class ServiceRequirement(BaseModel):
    id: str
    principal: str
    permission: str
    resource: str
    object_prefix: str | None = None
    requires_active_identity: bool = False


class Service(BaseModel):
    id: str
    name: str
    criticality: int
    identity: str
    description: str = ""
    requirements: list[ServiceRequirement]


class ImpersonationSession(BaseModel):
    """Metadata for a known short-lived impersonation credential (never persists bearer tokens)."""
    id: str
    target_service_account: str  # logical SA id (e.g. analytics)
    target_email: str = ""
    source_identity: str  # logical SA id (e.g. reports)
    delegates: list[str] = Field(default_factory=list)
    credential_type: Literal["access_token", "id_token"] = "access_token"
    scopes: list[str] = Field(default_factory=lambda: ["https://www.googleapis.com/auth/cloud-platform"])
    issued_at: datetime
    expires_at: datetime | None = None
    source_event_id: str | None = None
    status: Literal["ACTIVE", "EXPIRED", "CONTAINED", "UNKNOWN"] = "ACTIVE"
    observed: bool = True
    token_available_in_memory: bool = False

    def active_at(self, now: datetime) -> bool:
        return self.status == "ACTIVE" and (self.expires_at is None or now < self.expires_at)


class Environment(BaseModel):
    provider: Literal["gcp"] = "gcp"
    mode: Literal["fixture", "gcp"] = "fixture"
    environment_id: str = "fixture:local"
    project_id: str
    project_number: str = ""
    region: str = "us-central1"
    organization_id: str | None = None
    ancestry_status: Literal["standalone_no_org", "in_organization", "unknown"] = "standalone_no_org"
    discovered_at: datetime | None = None
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    discovery_complete: bool = True
    identities: list[Identity]
    resources: list[Resource]
    services: list[Service] = Field(default_factory=list)
    services_running: bool = True
    project_iam_policy: IamPolicy = Field(default_factory=IamPolicy)
    role_definitions: dict[str, RoleDefinition] = Field(default_factory=dict)
    hierarchy: list[ResourceHierarchyNode] = Field(default_factory=list)
    deny_policies: list[DenyPolicy] = Field(default_factory=list)
    pab_policies: list[PrincipalAccessBoundaryPolicy] = Field(default_factory=list)
    org_policies: list[OrgPolicyConstraint] = Field(default_factory=list)
    audit_config: dict[str, Any] = Field(default_factory=dict)
    monitoring_health: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    advisories: list[str] = Field(default_factory=list)
    guardrail_visibility: str = "standalone_no_org"  # complete | standalone_no_org | partial | unavailable

    def authorization_uncertainty(self) -> list[str]:
        out = list(self.warnings)
        if self.guardrail_visibility in ("unavailable", "partial"):
            out += [a for a in self.advisories if a not in out]
        return out

    def identity(self, logical_id: str) -> Identity | None:
        return next((i for i in self.identities if i.id == logical_id), None)

    def identity_by_email(self, email: str) -> Identity | None:
        clean = (email or "").removeprefix("serviceAccount:")
        return next((i for i in self.identities if i.email == clean), None)

    def resource(self, logical_id: str) -> Resource | None:
        return next((r for r in self.resources if r.id == logical_id), None)


class ChangeOp(BaseModel):
    """A single reviewable GCP configuration change with etag concurrency metadata."""
    op: Literal[
        "add_iam_binding_member",
        "remove_iam_binding_member",
        "restore_iam_policy_bindings",
        "set_service_account_enabled",
        "put_deny_policy_rule",
        "delete_deny_policy_rule",
    ]
    target: str  # logical target id (e.g. sensitive-bucket, analytics, document-service, project)
    target_type: Literal["project", "bucket", "service_account", "cloud_run", "deny_policy"] = "project"
    resource_name: str = ""
    role: str | None = None
    member: str | None = None
    condition: IamCondition | None = None
    bindings: list[IamBinding] | None = None
    deny_policy: DenyPolicy | None = None
    enabled: bool | None = None
    expected_etag: str = ""
    expected_previous: Any = None
    proposed_new: Any = None
    service_impact: list[str] = Field(default_factory=list)
    recovery_metadata: dict[str, Any] = Field(default_factory=dict)
    description: str = ""


# ----- API request models -----

class ApproveRequest(BaseModel):
    strategy_id: str
    approved_by: str = Field(min_length=1, max_length=80)
    acknowledge: bool = False


class RemediateRequest(BaseModel):
    action_id: int
    approval_token: str


class VerifyRequest(BaseModel):
    action_id: int | None = None


class OperationApproval(BaseModel):
    operation_token: str
    approved_by: str = Field(min_length=1, max_length=80)
    acknowledge: bool = False


class RollbackRequest(BaseModel):
    action_id: int
    operation_token: str | None = None
    approved_by: str | None = None
    acknowledge: bool = False
    preview_only: bool = False


class ScenarioRunRequest(BaseModel):
    operation_token: str | None = None
    approved_by: str | None = None
    acknowledge: bool = False


class ScenarioWorkflowRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")


class EvidenceObservationRequest(ScenarioWorkflowRequest):
    run_id: str = Field(min_length=1, max_length=32)


class ScenarioApproveRequest(BaseModel):
    run_id: str
    simulation_id: str
    strategy_id: str
    approved_by: str = Field(min_length=1, max_length=80)
    acknowledge: bool = False


class ScenarioRemediateRequest(BaseModel):
    action_id: int
    approval_token: str
    binding: dict[str, Any]


class ScenarioRunScope(BaseModel):
    run_id: str | None = None


class ScenarioRollbackRequest(BaseModel):
    run_id: str | None = None
    operation_token: str | None = None
    approved_by: str | None = Field(default=None, max_length=80)
    acknowledge: bool = False


class ResetRequest(BaseModel):
    operation_token: str | None = None
    approved_by: str = Field(default="operator", min_length=1, max_length=80)
    acknowledge: bool = False
    reenable_service_accounts: bool = True
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    coordinate_active_workflow: bool = False


class ResetPreviewRequest(BaseModel):
    reenable_service_accounts: bool = True


class FeedbackRequest(BaseModel):
    disposition: Literal["true_positive", "benign_true_positive", "false_positive"]
    analyst: str = Field(min_length=1, max_length=80)
    notes: str = Field(default="", max_length=1000)


class ReplayRequest(BaseModel):
    dataset: str


class WorkflowPreviewRequest(BaseModel):
    reenable_service_accounts: bool = True


class WorkflowStartRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    preview_id: str | None = Field(default=None, max_length=64)
    approved_by: str | None = Field(default=None, max_length=80)
    acknowledge: bool = False
    scope_mode: Literal["activation_only", "activation_and_containment"] = "activation_and_containment"
    allowed_targets: list[str] = Field(default_factory=list)
    allowed_operation_types: list[str] = Field(default_factory=list)
    max_disruption: float | None = Field(default=None, ge=0.0, le=1.0)
    reenable_service_accounts: bool = True


class WorkflowAuthorizeRequest(BaseModel):
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    purpose: Literal["scenario_activation", "containment", "rollback", "reset"] = "containment"
    approved_by: str = Field(min_length=1, max_length=80)
    acknowledge: bool = False
    simulation_id: str | None = Field(default=None, max_length=48)
    strategy_id: str | None = Field(default=None, max_length=80)
    max_disruption: float | None = Field(default=None, ge=0.0, le=1.0)
    allowed_targets: list[str] = Field(default_factory=list)
    allowed_operation_types: list[str] = Field(default_factory=list)
    reenable_service_accounts: bool | None = None


class WorkflowCancelRequest(BaseModel):
    reason: str = Field(default="operator_cancelled", max_length=200)


class OperatorLoginRequest(BaseModel):
    operator_name: str = Field(min_length=1, max_length=80)
    secret: str = Field(min_length=1, max_length=256)


class BaselineReverifyRequest(BaseModel):
    reason: str = Field(default="operator_requested", max_length=200)


class ResetV2ExecuteRequest(BaseModel):
    idempotency_key: str | None = Field(default=None, min_length=8, max_length=128, pattern=r"^[A-Za-z0-9_.:-]+$")
    operation_token: str | None = None
    approved_by: str = Field(default="", max_length=80)
    acknowledge: bool = False
    reenable_service_accounts: bool = True
    coordinate_active_workflow: bool = False
