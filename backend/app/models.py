"""SQLAlchemy ORM tables."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class EventRow(Base):
    __tablename__ = "events"
    __table_args__ = (
        UniqueConstraint("environment_id", "event_id", name="uq_events_env_event_id"),
        Index("ix_events_env_time", "environment_id", "event_time"),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    event_id: Mapped[str] = mapped_column(String(128), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    received_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    event_source: Mapped[str] = mapped_column(String(64))
    event_name: Mapped[str] = mapped_column(String(64))
    actor_identity: Mapped[str | None] = mapped_column(String(256), index=True)
    target_resource: Mapped[str | None] = mapped_column(String(256))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(32))
    normalized_data_json: Mapped[str] = mapped_column(Text)
    data_source: Mapped[str] = mapped_column(String(32))
    provider: Mapped[str] = mapped_column(String(16), default="firebase", server_default="firebase")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class IncidentRow(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_env_status", "environment_id", "status"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    title: Mapped[str] = mapped_column(String(200))
    scenario_id: Mapped[str | None] = mapped_column(String(64))
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    affected_identity: Mapped[str] = mapped_column(String(128), index=True)
    severity: Mapped[str] = mapped_column(String(16))
    severity_score: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(32), index=True)
    evidence_json: Mapped[str] = mapped_column(Text)
    mitre_json: Mapped[str] = mapped_column(Text)
    analysis_json: Mapped[str] = mapped_column(Text, default="{}")
    mode: Mapped[str] = mapped_column(String(16))
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SimulationRow(Base):
    __tablename__ = "simulations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    environment_revision: Mapped[str] = mapped_column(String(64))
    strategy_type: Mapped[str] = mapped_column(String(48))
    strategy_name: Mapped[str] = mapped_column(String(200))
    risk_reduction: Mapped[float | None] = mapped_column(Float, nullable=True)
    disruption: Mapped[float] = mapped_column(Float)
    score: Mapped[float | None] = mapped_column(Float, nullable=True)
    applicable: Mapped[bool] = mapped_column(Boolean)
    recommended: Mapped[bool] = mapped_column(Boolean, default=False)
    result_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ActionRow(Base):
    __tablename__ = "actions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    simulation_id: Mapped[int] = mapped_column(ForeignKey("simulations.id"))
    approval_status: Mapped[str] = mapped_column(String(24))
    execution_status: Mapped[str] = mapped_column(String(24))
    planned_changes_json: Mapped[str] = mapped_column(Text)
    execution_result_json: Mapped[str] = mapped_column(Text, default="{}")
    snapshot_reference: Mapped[str | None] = mapped_column(String(256), nullable=True)
    approval_token: Mapped[str] = mapped_column(String(64))
    approved_by: Mapped[str] = mapped_column(String(80))
    environment_revision: Mapped[str] = mapped_column(String(64))
    approval_expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class VerificationRow(Base):
    __tablename__ = "verifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    action_id: Mapped[int | None] = mapped_column(ForeignKey("actions.id"), nullable=True)
    security_status: Mapped[str] = mapped_column(String(16))
    availability_status: Mapped[str] = mapped_column(String(16))
    predicted_disruption: Mapped[float | None] = mapped_column(Float, nullable=True)
    actual_disruption: Mapped[float | None] = mapped_column(Float, nullable=True)
    result_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OperationRow(Base):
    """Recorded operator context: scenario setup, rollback, reset (used to label authorised activity)."""
    __tablename__ = "operations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    fencing_token: Mapped[int | None] = mapped_column(Integer, nullable=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32))
    reference: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(24))
    approved_by: Mapped[str | None] = mapped_column(String(80), nullable=True)
    details_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ScenarioRunRow(Base):
    """One execution of one canonical scenario (the user-facing workspace). Exactly one may be active per environment."""
    __tablename__ = "scenario_runs"
    __table_args__ = (
        Index("uq_active_run_per_env", "environment_id", unique=True, sqlite_where=text("active = 1")),
    )
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    run_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    status: Mapped[str] = mapped_column(String(32), index=True)
    active: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    archived: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    recovery_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    mode: Mapped[str] = mapped_column(String(16))
    incident_id: Mapped[int | None] = mapped_column(ForeignKey("incidents.id"), nullable=True)
    simulation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    baseline_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScenarioSnapshotRow(Base):
    """Immutable graph snapshot of one run at one lifecycle stage (baseline/attack/predicted/actual/rolled_back/reset)."""
    __tablename__ = "scenario_snapshots"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    run_id: Mapped[str] = mapped_column(String(32), index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    stage: Mapped[str] = mapped_column(String(32), index=True)
    environment_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    simulation_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    strategy_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    evidence_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    threat_context_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_type: Mapped[str | None] = mapped_column(String(16), nullable=True)
    graph_json: Mapped[str] = mapped_column(Text)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class ScenarioWorkflowRow(Base):
    """Durable orchestration record; credentials and approval secrets are never stored here."""
    __tablename__ = "scenario_workflows"
    __table_args__ = (
        UniqueConstraint("environment_id", "idempotency_key", name="uq_workflows_env_idempotency"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), index=True)
    request_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    mode: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(32), index=True)
    stage: Mapped[str] = mapped_column(String(64))
    outcome: Mapped[str | None] = mapped_column(String(48), nullable=True)
    stage_states_json: Mapped[str] = mapped_column(Text, default="{}", server_default="{}")
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    simulation_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    recommended_strategy_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    executed_strategy_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    environment_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    evidence_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    threat_context_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    session_context_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dependency_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    security_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    availability_status: Mapped[str | None] = mapped_column(String(24), nullable=True)
    report_status: Mapped[str] = mapped_column(String(24), default="PENDING", server_default="PENDING")
    report_revision_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    recovery_required: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False, server_default="0")
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    fencing_token: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    authorization_deadline_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ScenarioRehearsalRow(Base):
    """Legacy read-only archival table retained for migration history compatibility."""
    __tablename__ = "scenario_rehearsals"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="quarantine:legacy", server_default="quarantine:legacy", index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), unique=True, index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    result_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class EvidenceObservationRow(Base):
    """Read-only evidence wait observation scoped per environment and run."""
    __tablename__ = "evidence_observations"
    __table_args__ = (
        UniqueConstraint("environment_id", "idempotency_key", name="uq_observations_env_idempotency"),
    )
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), default="fixture:local", server_default="fixture:local", index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    run_id: Mapped[str] = mapped_column(String(32), index=True)
    status: Mapped[str] = mapped_column(String(24), index=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ----- LabController (workflow reservation + mutation lock), Auth, Intent, Reset, Recovery, Reporting tables -----

class LabSequenceRow(Base):
    """Monotonic persisted counters per environment (survives backend restarts)."""
    __tablename__ = "lab_sequences"
    environment_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(48), primary_key=True)
    value: Mapped[int] = mapped_column(Integer, default=0)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LabWorkflowReservationRow(Base):
    """Exclusive lab-level reservation held across the entire active workflow lifecycle (incl. wait/pause)."""
    __tablename__ = "lab_workflow_reservations"
    environment_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_kind: Mapped[str] = mapped_column(String(24))  # workflow | reset | rollback
    owner_id: Mapped[str] = mapped_column(String(48), index=True)
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    holder_id: Mapped[str] = mapped_column(String(64))
    fencing_token: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE")  # ACTIVE | CANCELLING | TRANSFERRING
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    heartbeat_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LabMutationLockRow(Base):
    """Short-lived exclusive lock strictly around external GCP/Fixture mutations; never releases workflow reservation."""
    __tablename__ = "lab_mutation_locks"
    environment_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    owner_id: Mapped[str] = mapped_column(String(48), index=True)
    operation: Mapped[str] = mapped_column(String(48))
    holder_id: Mapped[str] = mapped_column(String(64))
    fencing_token: Mapped[int] = mapped_column(Integer)
    acquired_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    heartbeat_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class OperationIntentRow(Base):
    """Write-ahead operation journal; crash between INTENT_PENDING and APPLIED/FAILED marks operation UNCERTAIN."""
    __tablename__ = "operation_intents"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    owner_kind: Mapped[str] = mapped_column(String(24))  # workflow | reset | rollback
    owner_id: Mapped[str] = mapped_column(String(48), index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    fencing_token: Mapped[int] = mapped_column(Integer)
    operation_digest: Mapped[str] = mapped_column(String(64))
    op_index: Mapped[int] = mapped_column(Integer, default=0)
    op_json: Mapped[str] = mapped_column(Text)
    expected_state_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(24), index=True)  # INTENT_PENDING | APPLIED | FAILED | UNCERTAIN | RECONCILED
    result_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class OperatorSessionRow(Base):
    """Server-side application operator authentication session (distinct from GCP IAM execution principal)."""
    __tablename__ = "operator_sessions"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64))
    operator_name: Mapped[str] = mapped_column(String(80))
    auth_method: Mapped[str] = mapped_column(String(48))
    client_origin: Mapped[str | None] = mapped_column(String(128), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WorkflowPreviewRow(Base):
    """Persisted server-side preview digest binding workflow/reset previews to exact revisions."""
    __tablename__ = "workflow_previews"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    kind: Mapped[str] = mapped_column(String(24), default="workflow")  # workflow | reset | rollback
    scenario_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    operator_session_id: Mapped[str | None] = mapped_column(ForeignKey("operator_sessions.id"), nullable=True)
    preview_digest: Mapped[str] = mapped_column(String(64))
    plan_json: Mapped[str] = mapped_column(Text)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class WorkflowAuthorizationRow(Base):
    """Server-side scoped authorization bound to environment, operator, GCP principal, revisions, and purpose."""
    __tablename__ = "workflow_authorizations"
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(128), index=True)
    workflow_id: Mapped[str | None] = mapped_column(ForeignKey("scenario_workflows.id"), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    purpose: Mapped[str] = mapped_column(String(32), index=True)  # baseline_restoration | scenario_activation | containment | reset | rollback
    project_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    account_id: Mapped[str] = mapped_column(String(64), default="", server_default="")
    region: Mapped[str] = mapped_column(String(32))
    operator_session_id: Mapped[str | None] = mapped_column(ForeignKey("operator_sessions.id"), nullable=True)
    operator_name: Mapped[str] = mapped_column(String(80))
    cloud_principal: Mapped[str] = mapped_column(String(256), default="", server_default="")
    aws_principal_arn: Mapped[str] = mapped_column(String(256), default="", server_default="")
    approved_by: Mapped[str] = mapped_column(String(80))
    auth_method: Mapped[str] = mapped_column(String(48))
    activation_digest: Mapped[str] = mapped_column(String(64), default="")
    environment_revision: Mapped[str] = mapped_column(String(64), default="")
    session_revision: Mapped[str] = mapped_column(String(64), default="")
    allowed_targets_json: Mapped[str] = mapped_column(Text, default="[]")
    allowed_operation_types_json: Mapped[str] = mapped_column(Text, default="[]")
    maximum_disruption: Mapped[float | None] = mapped_column(Float, nullable=True)
    bound_simulation_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    bound_strategy_id: Mapped[str | None] = mapped_column(String(80), nullable=True)
    bound_evidence_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bound_threat_context_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    bound_operation_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(24), default="ACTIVE", index=True)  # ACTIVE | CONSUMED | INVALIDATED | EXPIRED
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class IdempotencyRecordRow(Base):
    """Scoped idempotency cache with canonical request_digest validation."""
    __tablename__ = "idempotency_records"
    __table_args__ = (UniqueConstraint("environment_id", "operation", "idempotency_key", name="uq_idem_env_op_key"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    operation: Mapped[str] = mapped_column(String(48))
    idempotency_key: Mapped[str] = mapped_column(String(128))
    request_digest: Mapped[str] = mapped_column(String(64))
    resource_id: Mapped[str] = mapped_column(String(64))
    status_code: Mapped[int] = mapped_column(Integer, default=202)
    response_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MonitoringCheckpointRow(Base):
    """Durable Cloud Logging ingestion checkpoints scoped by environment."""
    __tablename__ = "monitoring_checkpoints"
    __table_args__ = (UniqueConstraint("environment_id", "source", "checkpoint_key", name="uq_mon_ckpt"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    source: Mapped[str] = mapped_column(String(48))
    checkpoint_key: Mapped[str] = mapped_column(String(128))
    cursor: Mapped[str] = mapped_column(String(512), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LabBaselineRow(Base):
    """Persisted baseline verification state per environment (Fixture auto-verifies; Live GCP begins UNVERIFIED)."""
    __tablename__ = "lab_baseline_states"
    environment_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(48), default="BASELINE_UNVERIFIED")
    baseline_revision: Mapped[str | None] = mapped_column(String(64), nullable=True)
    temporary_protection: Mapped[bool] = mapped_column(Boolean, default=False)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LabRecoveryRow(Base):
    """Persistent laboratory-level recovery requirement (independent of whether an active run exists)."""
    __tablename__ = "lab_recovery_states"
    environment_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    required: Mapped[bool] = mapped_column(Boolean, default=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    failed_operation: Mapped[str | None] = mapped_column(String(64), nullable=True)
    workflow_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    reset_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    uncertain_intent_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class LabResetRow(Base):
    """Persisted 11-stage lab reset execution record."""
    __tablename__ = "lab_reset_records"
    __table_args__ = (UniqueConstraint("environment_id", "idempotency_key", name="uq_resets_env_idempotency"),)
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    idempotency_key: Mapped[str] = mapped_column(String(128), index=True)
    request_digest: Mapped[str] = mapped_column(String(64))
    stage: Mapped[str] = mapped_column(String(64))
    stage_states_json: Mapped[str] = mapped_column(Text, default="{}")
    status: Mapped[str] = mapped_column(String(32), index=True)  # PENDING | RUNNING | COMPLETED | FAILED | INTERRUPTED | CANCELLED
    outcome: Mapped[str | None] = mapped_column(String(48), nullable=True)  # RESET_VERIFIED | RESTORED_UNVERIFIED | RESET_INCOMPLETE | RESET_FAILED
    configuration_restored: Mapped[bool] = mapped_column(Boolean, default=False)
    known_sessions_contained: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    legitimate_services_verified: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    baseline_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    archived_run_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    coordinated_workflow_id: Mapped[str | None] = mapped_column(String(48), nullable=True)
    fencing_token: Mapped[int] = mapped_column(Integer, default=0)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportRevisionRow(Base):
    """Immutable workflow/run report revisions keyed by workflow_id (supports run_id=null summaries)."""
    __tablename__ = "report_revisions"
    __table_args__ = (UniqueConstraint("environment_id", "workflow_id", "revision_no", name="uq_report_wf_rev"),)
    id: Mapped[str] = mapped_column(String(48), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    workflow_id: Mapped[str | None] = mapped_column(ForeignKey("scenario_workflows.id"), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    revision_no: Mapped[int] = mapped_column(Integer, default=1)
    report_status: Mapped[str] = mapped_column(String(24), default="READY")  # PENDING | READY | FAILED
    workflow_status_snapshot: Mapped[str | None] = mapped_column(String(32), nullable=True)
    outcome_snapshot: Mapped[str | None] = mapped_column(String(48), nullable=True)
    security_status_snapshot: Mapped[str | None] = mapped_column(String(24), nullable=True)
    availability_status_snapshot: Mapped[str | None] = mapped_column(String(24), nullable=True)
    frozen: Mapped[bool] = mapped_column(Boolean, default=True)
    content_digest: Mapped[str] = mapped_column(String(64), default="")
    report_json: Mapped[str] = mapped_column(Text, default="{}")
    report_html: Mapped[str] = mapped_column(Text, default="")
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class LateEvidenceSupplementRow(Base):
    """Append-only record of legitimate late Cloud Audit Log / Pub/Sub events attributed after a run was archived."""
    __tablename__ = "late_evidence_supplements"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    run_id: Mapped[str] = mapped_column(String(32), index=True)
    scenario_id: Mapped[str] = mapped_column(String(64), index=True)
    event_id: Mapped[str] = mapped_column(String(128), index=True)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportSupplementRow(Base):
    """Append-only supplements (reset outcome, rollback outcome, late evidence) linked to frozen reports."""
    __tablename__ = "report_supplements"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    report_revision_id: Mapped[str | None] = mapped_column(ForeignKey("report_revisions.id"), nullable=True, index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    kind: Mapped[str] = mapped_column(String(32))  # reset | rollback | late_evidence
    payload_json: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class TelemetryInboxRow(Base):
    """Durable transactional SQLite inbox for Firebase instrumentation & local Document Service events."""
    __tablename__ = "telemetry_inbox"
    __table_args__ = (UniqueConstraint("environment_id", "event_id", name="uq_inbox_env_ev"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    event_id: Mapped[str] = mapped_column(String(128), index=True)
    payload_json: Mapped[str] = mapped_column(Text)
    status: Mapped[str] = mapped_column(String(24), default="PENDING", index=True)  # PENDING | PROCESSED | FAILED
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class FirebaseSessionRow(Base):
    """Durable session metadata; bearer credentials remain only in process memory."""
    __tablename__ = "firebase_sessions"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    environment_id: Mapped[str] = mapped_column(String(64), index=True)
    workflow_id: Mapped[str | None] = mapped_column(String(48), nullable=True, index=True)
    run_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    identity_id: Mapped[str] = mapped_column(String(64))
    uid: Mapped[str] = mapped_column(String(128))
    claims_json: Mapped[str] = mapped_column(Text, default="{}")
    auth_time: Mapped[int] = mapped_column(Integer)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    verification_status: Mapped[str] = mapped_column(String(24), default="PENDING")
    containment_state: Mapped[str] = mapped_column(String(24), default="UNKNOWN")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SchemaMigrationRow(Base):
    """Versioned migration audit trail."""
    __tablename__ = "schema_migrations"
    version: Mapped[str] = mapped_column(String(64), primary_key=True)
    applied_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    notes: Mapped[str] = mapped_column(Text, default="")
