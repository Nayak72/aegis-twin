"""Canonical workflow, reset, and lab-health state machine definitions."""
from __future__ import annotations

WORKFLOW_STAGES: tuple[str, ...] = (
    "VALIDATING_ENVIRONMENT",
    "WAITING_FOR_ACTIVATION_AUTHORIZATION",
    "VALIDATING_ACTIVATION_AUTHORIZATION",
    "RESTORING_BASELINE",
    "VERIFYING_BASELINE",
    "ARCHIVING_PREVIOUS_RUN",
    "ACTIVATING_SCENARIO",
    "CAPTURING_ATTACK_STATE",
    "WAITING_FOR_EVIDENCE",
    "DETECTING_THREATS",
    "ANALYZING_ATTACK_PATHS",
    "SIMULATING_STRATEGIES",
    "SELECTING_STRATEGY",
    "VALIDATING_CONTAINMENT_AUTHORIZATION",
    "WAITING_FOR_CONTAINMENT_AUTHORIZATION",
    "EXECUTING_CONTAINMENT",
    "VERIFYING_OUTCOME",
    "GENERATING_REPORT",
    "REPORT_READY",
)

MUTATING_WORKFLOW_STAGES = frozenset({
    "RESTORING_BASELINE",
    "ACTIVATING_SCENARIO",
    "EXECUTING_CONTAINMENT",
})

RESUMABLE_READ_STAGES = frozenset({
    "VALIDATING_ENVIRONMENT",
    "WAITING_FOR_ACTIVATION_AUTHORIZATION",
    "VALIDATING_ACTIVATION_AUTHORIZATION",
    "WAITING_FOR_EVIDENCE",
    "DETECTING_THREATS",
    "ANALYZING_ATTACK_PATHS",
    "SIMULATING_STRATEGIES",
    "SELECTING_STRATEGY",
    "VALIDATING_CONTAINMENT_AUTHORIZATION",
    "WAITING_FOR_CONTAINMENT_AUTHORIZATION",
    "VERIFYING_OUTCOME",
    "GENERATING_REPORT",
})

WORKFLOW_STAGE_TRANSITIONS: dict[str, frozenset[str]] = {
    "VALIDATING_ENVIRONMENT": frozenset({
        "WAITING_FOR_ACTIVATION_AUTHORIZATION",  # Live AWS without a pre-bound activation authorization
        "VALIDATING_ACTIVATION_AUTHORIZATION",  # Fixture, or Live AWS pre-authorized at start (waiting SKIPPED)
        "GENERATING_REPORT",
    }),
    "WAITING_FOR_ACTIVATION_AUTHORIZATION": frozenset({
        "VALIDATING_ACTIVATION_AUTHORIZATION",  # MUST always revalidate before RESTORING_BASELINE
        "GENERATING_REPORT",
    }),
    "VALIDATING_ACTIVATION_AUTHORIZATION": frozenset({
        "RESTORING_BASELINE",
        "WAITING_FOR_ACTIVATION_AUTHORIZATION",  # stale / expired / missing authorization -> re-authorize
        "GENERATING_REPORT",
    }),
    "RESTORING_BASELINE": frozenset({
        "VERIFYING_BASELINE",
        "GENERATING_REPORT",
    }),
    "VERIFYING_BASELINE": frozenset({
        "ARCHIVING_PREVIOUS_RUN",
        "GENERATING_REPORT",
    }),
    "ARCHIVING_PREVIOUS_RUN": frozenset({
        "ACTIVATING_SCENARIO",
        "GENERATING_REPORT",
    }),
    "ACTIVATING_SCENARIO": frozenset({
        "CAPTURING_ATTACK_STATE",
        "GENERATING_REPORT",
    }),
    "CAPTURING_ATTACK_STATE": frozenset({
        "WAITING_FOR_EVIDENCE",
        "GENERATING_REPORT",
    }),
    "WAITING_FOR_EVIDENCE": frozenset({
        "DETECTING_THREATS",
        "GENERATING_REPORT",
    }),
    "DETECTING_THREATS": frozenset({
        "ANALYZING_ATTACK_PATHS",
        "GENERATING_REPORT",
    }),
    "ANALYZING_ATTACK_PATHS": frozenset({
        "SIMULATING_STRATEGIES",
        "GENERATING_REPORT",
    }),
    "SIMULATING_STRATEGIES": frozenset({
        "SELECTING_STRATEGY",
        "GENERATING_REPORT",
    }),
    "SELECTING_STRATEGY": frozenset({
        "VALIDATING_CONTAINMENT_AUTHORIZATION",
        "GENERATING_REPORT",
    }),
    "VALIDATING_CONTAINMENT_AUTHORIZATION": frozenset({
        "EXECUTING_CONTAINMENT",
        "WAITING_FOR_CONTAINMENT_AUTHORIZATION",
        "SIMULATING_STRATEGIES",  # recalculation if revisions drifted
        "GENERATING_REPORT",
    }),
    "WAITING_FOR_CONTAINMENT_AUTHORIZATION": frozenset({
        "VALIDATING_CONTAINMENT_AUTHORIZATION",  # MUST always revalidate before EXECUTING_CONTAINMENT
        "SIMULATING_STRATEGIES",
        "GENERATING_REPORT",
    }),
    "EXECUTING_CONTAINMENT": frozenset({
        "VERIFYING_OUTCOME",
        "GENERATING_REPORT",
    }),
    "VERIFYING_OUTCOME": frozenset({
        "GENERATING_REPORT",
    }),
    "GENERATING_REPORT": frozenset({
        "REPORT_READY",
    }),
    "REPORT_READY": frozenset(),
}

WORKFLOW_STATUSES = frozenset({
    "PENDING",
    "RUNNING",
    "WAITING_FOR_EVIDENCE",
    "WAITING_FOR_AUTHORIZATION",
    "CANCEL_REQUESTED",
    "COMPLETED",
    "BLOCKED",
    "FAILED",
    "TIMED_OUT",
    "INTERRUPTED",
    "CANCELLED",
})

TERMINAL_WORKFLOW_STATUSES = frozenset({
    "COMPLETED",
    "BLOCKED",
    "FAILED",
    "TIMED_OUT",
    "INTERRUPTED",
    "CANCELLED",
})

ACTIVE_WORKFLOW_STATUSES = WORKFLOW_STATUSES - TERMINAL_WORKFLOW_STATUSES

STAGE_STATUSES = frozenset({"PENDING", "RUNNING", "COMPLETED", "SKIPPED", "FAILED", "BLOCKED", "CANCELLED"})

LAB_HEALTH_STATES = frozenset({
    "BASELINE_VERIFIED",
    "BASELINE_WITH_SESSION_PROTECTION",
    "SCENARIO_ACTIVE",
    "MUTATION_IN_PROGRESS",
    "RECOVERY_REQUIRED",
    "BASELINE_UNVERIFIED",
    "ENVIRONMENT_UNAVAILABLE",
})

RESET_STAGES: tuple[str, ...] = (
    "PREVIEW",
    "AUTHORIZATION",
    "ACQUIRING_OWNERSHIP",
    "RESTORING",
    "REDISCOVERING",
    "VERIFYING_CONFIGURATION",
    "VERIFYING_SESSIONS",
    "VERIFYING_SERVICES",
    "ARCHIVING",
    "INVALIDATING_AUTHORIZATIONS",
    "FINALIZING",
)

RESET_OUTCOMES = frozenset({"RESET_VERIFIED", "RESTORED_UNVERIFIED", "RESET_INCOMPLETE", "RESET_FAILED"})

# Stages that are skipped only when unnecessary (included in total_applicable denominator ONLY when entered or settled)
OPTIONAL_AUTH_STAGES = frozenset({"WAITING_FOR_ACTIVATION_AUTHORIZATION", "WAITING_FOR_CONTAINMENT_AUTHORIZATION"})

# Authorization failures at a VALIDATING_*_AUTHORIZATION boundary that a fresh operator authorization can resolve
# (the workflow pauses again). Anything else (principal changed, operator invalid, scope mismatch) blocks.
REAUTHORIZABLE_ERRORS = frozenset({
    "authorization_required",
    "authorization_expired",
    "authorization_stale_revision",
    "authorization_digest_mismatch",
    "authorization_stale_simulation",
    "authorization_stale_evidence",
    "authorization_stale_threat_context",
    "authorization_strategy_mismatch",
    "disruption_exceeds_authorization",
    "target_outside_authorization",
    "op_outside_authorization",
})


def initial_stage_states() -> dict[str, dict]:
    return {s: {"status": "PENDING", "started_at": None, "finished_at": None, "duration_ms": None, "error": None} for s in WORKFLOW_STAGES}


def initial_reset_stage_states() -> dict[str, dict]:
    return {s: {"status": "PENDING", "started_at": None, "finished_at": None, "duration_ms": None, "error": None} for s in RESET_STAGES}


def validate_stage_transition(current_stage: str, next_stage: str) -> None:
    if current_stage == next_stage:
        return
    allowed = WORKFLOW_STAGE_TRANSITIONS.get(current_stage)
    if allowed is None or next_stage not in allowed:
        raise ValueError(f"illegal workflow stage transition: {current_stage} -> {next_stage}")


def compute_progress_pct(stage_states: dict[str, dict], status: str) -> int:
    """Compute progress from actual completed/skipped applicable stages (never timers or numeric index alone)."""
    if not stage_states:
        return 0
    applicable = [s for s in WORKFLOW_STAGES if s in stage_states]
    if not applicable:
        return 0
    done = sum(1 for s in applicable if stage_states[s].get("status") in ("COMPLETED", "SKIPPED"))
    if status == "COMPLETED" and stage_states.get("REPORT_READY", {}).get("status") == "COMPLETED":
        return 100
    return min(100, round(100 * done / len(applicable)))
