"""Pydantic data models for AegisTwin Firebase Spark digital twin & universal workflow API."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IdentityType = Literal["FIREBASE_USER"]
ResourceType = Literal["FIRESTORE_COLLECTION", "LOCAL_DOCUMENT_SERVICE"]
PermissionDecisionOutcome = Literal["ALLOW", "DENY", "UNKNOWN"]


class FirestoreRule(BaseModel):
    """Single deterministic allow rule in Firestore Security Rules."""
    id: str
    collection: str  # reporting_assets | customer_records | sensitive_documents | *
    operations: list[str] = Field(default_factory=lambda: ["get"])  # get, list, read, create, update, delete, write
    allowed_roles: list[str] = Field(default_factory=list)
    allowed_entitlement: str | None = None
    allowed_scopes: list[str] = Field(default_factory=list)
    allowed_uids: list[str] = Field(default_factory=list)
    allow_public: bool = False
    require_email_verified: bool = True
    require_lab_claim: bool = True
    document_id_pattern: str | None = None
    document_owner_field: str | None = None
    query_limit_max: int | None = None
    query_where_required: dict[str, Any] = Field(default_factory=dict)
    min_auth_time_by_uid: dict[str, int] = Field(default_factory=dict)
    condition_expression: str = ""
    description: str = ""


class SecurityRulesPolicy(BaseModel):
    """Firestore Security Rules ruleset model (always default-deny)."""
    ruleset_name: str = ""
    etag: str = ""
    rules_version: str = "2"
    default_deny: bool = True
    rules: list[FirestoreRule] = Field(default_factory=list)
    unparsed_statements: list[str] = Field(default_factory=list)


class DocumentServicePolicy(BaseModel):
    """Authorization policy enforced by the locally hosted Document Service."""
    etag: str = ""
    require_firebase_id_token: bool = True
    expected_audience: str = ""
    allowed_roles: list[str] = Field(default_factory=lambda: ["document_caller"])
    required_scope: str = "document_service:invoke"
    revoked_before_by_uid: dict[str, int] = Field(default_factory=dict)
    runtime_identity: str = "document"


class Identity(BaseModel):
    """Synthetic Firebase Auth user + controlled entitlement & session-control state modeled in the digital twin."""
    id: str  # logical lab id: controller | reports | document | analytics | document-caller
    name: str
    email: str
    uid: str = ""
    type: IdentityType = "FIREBASE_USER"
    resource_name: str = ""
    disabled: bool = False
    email_verified: bool = True
    custom_claims: dict[str, Any] = Field(default_factory=dict)
    allowed_collections: list[str] = Field(default_factory=list)
    document_service_invoke: bool = False
    session_min_auth_time: int = 0
    block_elevated_claims: bool = False
    tokens_valid_after: datetime | None = None
    last_used: datetime | None = None
    protected: bool = False
    labels: dict[str, str] = Field(default_factory=dict)
    description: str = ""
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    warnings: list[str] = Field(default_factory=list)

    @property
    def member(self) -> str:
        return f"firebaseUser:{self.email}"

    @property
    def credential_active(self) -> bool:
        return not self.disabled

    @property
    def role(self) -> str:
        return str(self.custom_claims.get("role") or "")


class Resource(BaseModel):
    """Firestore synthetic collection or locally hosted Document Service."""
    id: str  # report-assets | sensitive-documents | customers | document-service
    name: str
    type: ResourceType
    resource_name: str
    project_id: str = ""
    location: str = "local-spark"
    parent: str = ""
    criticality: int = 1
    critical: bool = False
    protected: bool = False
    monitoring: bool = False
    collection_name: str = ""
    document_ids: list[str] = Field(default_factory=list)
    document_metadata: dict[str, dict[str, Any]] = Field(default_factory=dict)
    runtime_identity: str | None = None  # local Document Service -> logical runtime identity ("document")
    service_url: str | None = None
    verify_firebase_token: bool = True
    returns_data_from: list[dict[str, Any]] = Field(default_factory=list)
    labels: dict[str, str] = Field(default_factory=dict)
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    warnings: list[str] = Field(default_factory=list)

    def probe_targets(self, prefix: str | None = None) -> list[str]:
        if self.type == "FIRESTORE_COLLECTION":
            docs = [d for d in self.document_ids if not prefix or d.startswith(prefix)]
            return [f"{self.collection_name}/{d}" for d in docs] or [f"{self.collection_name}/*"]
        return [self.resource_name]


class ServiceRequirement(BaseModel):
    id: str
    principal: str
    permission: str
    resource: str
    document_prefix: str | None = None
    requires_active_identity: bool = False


class Service(BaseModel):
    id: str
    name: str
    criticality: int
    identity: str
    description: str = ""
    requirements: list[ServiceRequirement]


class AuthSession(BaseModel):
    """Metadata for a minted Firebase ID token (captures stale claims & auth_time; never persists raw JWTs)."""
    id: str
    identity_id: str  # logical identity that signed in (e.g. reports)
    target_role: str = ""  # elevated role or entitlement captured in token (e.g. analytics)
    uid: str = ""
    email: str = ""
    claims_snapshot: dict[str, Any] = Field(default_factory=dict)
    auth_time: int = 0
    issued_at: datetime
    expires_at: datetime | None = None
    source_event_id: str | None = None
    status: Literal["ACTIVE", "EXPIRED", "REVOKED", "CONTAINED", "UNKNOWN"] = "ACTIVE"
    observed: bool = True
    token_available_in_memory: bool = False

    @property
    def target_service_account(self) -> str:
        # Backward-compatible attribute used by generic session views
        return self.identity_id

    @property
    def source_identity(self) -> str:
        return self.identity_id

    def active_at(self, now: datetime) -> bool:
        return self.status == "ACTIVE" and (self.expires_at is None or now < self.expires_at)


ImpersonationSession = AuthSession


class Environment(BaseModel):
    provider: Literal["firebase"] = "firebase"
    mode: Literal["fixture", "firebase"] = "fixture"
    environment_id: str = "fixture:local"
    project_id: str
    project_number: str = ""
    firestore_database: str = "(default)"
    region: str = "local-spark"
    plan: str = "spark"
    billing_required: bool = False
    discovered_at: datetime | None = None
    discovery_status: Literal["complete", "partial", "failed", "unknown"] = "complete"
    discovery_complete: bool = True
    identities: list[Identity]
    resources: list[Resource]
    services: list[Service] = Field(default_factory=list)
    services_running: bool = True
    security_rules: SecurityRulesPolicy = Field(default_factory=SecurityRulesPolicy)
    document_service_policy: DocumentServicePolicy = Field(default_factory=DocumentServicePolicy)
    firestore_database_edition: str = "STANDARD"
    firestore_free_tier: bool | None = True
    monitoring_health: dict[str, Any] = Field(default_factory=dict)
    warnings: list[str] = Field(default_factory=list)
    advisories: list[str] = Field(default_factory=list)
    guardrail_visibility: str = "complete"  # complete | partial | unavailable

    def authorization_uncertainty(self) -> list[str]:
        out = list(self.warnings)
        if self.guardrail_visibility in ("unavailable", "partial"):
            out += [a for a in self.advisories if a not in out]
        if self.security_rules.unparsed_statements:
            for st in self.security_rules.unparsed_statements:
                msg = f"Unrecognized Firestore Security Rules construct: {st}"
                if msg not in out:
                    out.append(msg)
        return out

    def identity(self, logical_id: str) -> Identity | None:
        return next((i for i in self.identities if i.id == logical_id), None)

    def identity_by_email(self, email: str) -> Identity | None:
        clean = (email or "").removeprefix("firebaseUser:")
        return next((i for i in self.identities if i.email == clean), None)

    def identity_by_uid(self, uid: str) -> Identity | None:
        return next((i for i in self.identities if i.uid and i.uid == uid), None)

    def resource(self, logical_id: str) -> Resource | None:
        return next((r for r in self.resources if r.id == logical_id), None)


class ChangeOp(BaseModel):
    """A single reviewable Firebase Spark authorization or entitlement change."""
    op: Literal[
        "grant_collection_entitlement",
        "revoke_collection_entitlement",
        "restore_user_entitlements",
        "grant_firebase_claim",
        "revoke_firebase_claim",
        "restore_firebase_claims",
        "set_firebase_user_enabled",
        "restrict_firebase_sessions",
        "clear_session_restrictions",
        "grant_document_service_access",
        "revoke_document_service_access",
        "add_firestore_rule_grant",
        "remove_firestore_rule_grant",
        "restore_firestore_rules",
        "restore_document_service_policy",
    ]
    target: str  # logical identity or resource id
    target_type: Literal["firebase_user", "lab_entitlements", "session_controls", "firestore_rules", "document_service"] = "lab_entitlements"
    resource_name: str = ""
    collection: str | None = None
    allowed_collections: list[str] | None = None
    document_service_invoke: bool | None = None
    rule: FirestoreRule | None = None
    rules: list[FirestoreRule] | None = None
    rule_id: str | None = None
    role: str | None = None
    claim_key: str | None = None
    claim_value: Any = None
    claims: dict[str, Any] | None = None
    enabled: bool | None = None
    min_auth_time: int | None = None
    block_elevated_claims: bool | None = None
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
