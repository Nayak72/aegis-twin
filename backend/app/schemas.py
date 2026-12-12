"""Pydantic data models shared by fixture and AWS modes."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IdentityType = Literal["IAM_USER", "IAM_ROLE"]
ResourceType = Literal["S3_BUCKET", "DYNAMODB_TABLE", "LAMBDA_FUNCTION"]


class Policy(BaseModel):
    name: str
    document: dict[str, Any]
    kind: Literal["inline", "managed"] = "inline"
    arn: str | None = None


class AccessKey(BaseModel):
    access_key_id: str
    status: Literal["Active", "Inactive"] = "Active"
    designated: bool = False


class Identity(BaseModel):
    id: str  # logical lab id, e.g. lab-reports-user
    name: str  # real IAM name
    type: IdentityType
    arn: str
    policies: list[Policy] = Field(default_factory=list)
    trust_policy: dict[str, Any] | None = None
    permissions_boundary: Policy | None = None
    last_used: datetime | None = None  # roles: RoleLastUsed from discovery (unobserved sessions are plausible if recent)
    access_keys: list[AccessKey] = Field(default_factory=list)
    protected: bool = False
    tags: dict[str, str] = Field(default_factory=dict)

    @property
    def credential_active(self) -> bool:
        if self.type != "IAM_USER":
            return True
        return any(k.status == "Active" for k in self.access_keys)

    def inline(self, name: str) -> Policy | None:
        return next((p for p in self.policies if p.kind == "inline" and p.name == name), None)


class Resource(BaseModel):
    id: str
    name: str
    type: ResourceType
    arn: str
    criticality: int = 1
    critical: bool = False
    protected: bool = False
    monitoring: bool = False
    objects: list[str] = Field(default_factory=list)  # S3 object keys (designated dummy data)
    execution_role: str | None = None  # Lambda -> logical role id
    returns_data_from: list[dict[str, Any]] = Field(default_factory=list)  # Lambda data exposure
    resource_policy: dict[str, Any] | None = None
    tags: dict[str, str] = Field(default_factory=dict)

    def probe_arns(self, prefix: str | None = None) -> list[str]:
        if self.type == "S3_BUCKET":
            keys = [k for k in self.objects if not prefix or k.startswith(prefix)]
            return [f"{self.arn}/{k}" for k in keys] or [f"{self.arn}/*"]
        return [self.arn]


class ServiceRequirement(BaseModel):
    id: str
    principal: str
    action: str
    resource: str
    object_prefix: str | None = None
    requires_active_credential: bool = False


class Service(BaseModel):
    id: str
    name: str
    criticality: int
    identity: str
    description: str = ""
    requirements: list[ServiceRequirement]


class RoleSession(BaseModel):
    """A known, already-issued role session (incident-scoped)."""
    id: str
    role_id: str
    issued_to: str
    issued_at: datetime
    expires_at: datetime | None = None
    source_event_id: str | None = None
    session_name: str | None = None
    session_policy: dict[str, Any] | None = None  # inline session policy passed to AssumeRole, if observed

    def active_at(self, now: datetime) -> bool:
        return self.expires_at is None or now < self.expires_at


class Environment(BaseModel):
    mode: Literal["fixture", "aws"] = "fixture"
    account_id: str
    region: str
    discovered_at: datetime | None = None
    identities: list[Identity]
    resources: list[Resource]
    services: list[Service] = Field(default_factory=list)
    services_running: bool = True
    scps: list[Policy] = Field(default_factory=list)  # service control policies that apply to the lab account
    # Authorization-modelling warnings (policy elements the engine cannot evaluate: those edges are UNKNOWN).
    warnings: list[str] = Field(default_factory=list)
    # Core resource discovery (IAM, S3, DynamoDB, Lambda) completed. Discovery raises on any core failure, so a
    # returned environment is topologically complete; this is never cleared by advisories.
    discovery_complete: bool = True
    # Organizational guardrail (SCP) visibility: complete | not_in_organization | observed_only | unavailable.
    # "unavailable" never means "no SCPs": reachability claims may be over-approximations (an unreadable SCP can only
    # deny MORE), so exposure conclusions stay marked as guardrail-uncertain.
    guardrail_visibility: str = "complete"
    advisories: list[str] = Field(default_factory=list)  # expected access limits (e.g. member account cannot read SCPs)

    def authorization_uncertainty(self) -> list[str]:
        out = list(self.warnings)
        if self.guardrail_visibility in ("unavailable", "observed_only"):
            out += [a for a in self.advisories if a not in out]
        return out

    def identity(self, logical_id: str) -> Identity | None:
        return next((i for i in self.identities if i.id == logical_id), None)

    def resource(self, logical_id: str) -> Resource | None:
        return next((r for r in self.resources if r.id == logical_id), None)


class ChangeOp(BaseModel):
    """A single, reviewable configuration change on a lab identity."""
    op: Literal["put_inline_policy", "delete_inline_policy", "set_access_key_status", "put_trust_policy", "put_resource_policy"]
    target: str  # logical identity id (or logical bucket id for put_resource_policy)
    policy_name: str | None = None
    document: dict[str, Any] | None = None
    access_key_id: str | None = None
    status: Literal["Active", "Inactive"] | None = None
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
    operation_token: str
    approved_by: str = Field(min_length=1, max_length=80)
    acknowledge: bool = False
    reactivate_keys: bool = True


class ResetPreviewRequest(BaseModel):
    reactivate_keys: bool = True


class FeedbackRequest(BaseModel):
    disposition: Literal["true_positive", "benign_true_positive", "false_positive"]
    analyst: str = Field(min_length=1, max_length=80)
    notes: str = Field(default="", max_length=1000)


class ReplayRequest(BaseModel):
    dataset: str
