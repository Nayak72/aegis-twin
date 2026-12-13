"""Process-wide runtime: settings, lab adapter, cached environment and monitoring status."""
from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager

from ..config import Settings
from ..core.changes import environment_revision
from ..core.lab_model import utcnow
from ..errors import ServiceError
from ..schemas import Environment

log = logging.getLogger("aegistwin")


class Runtime:
    def __init__(self, settings: Settings, adapter):
        self.settings = settings
        self.adapter = adapter
        self.lab = adapter.lab
        self._env: Environment | None = None
        self._env_gen = 0  # bumped whenever the cached environment is replaced
        self.last_discovery_error: str | None = None
        # Short critical sections only (environment cache). Never held across AWS network calls, IAM propagation waits
        # or CloudTrail delivery waits, so ingestion, drift checks and reads are never blocked behind a long workflow.
        self.lock = threading.RLock()
        # Exclusive ownership of workflow mutations (scenario activation, reset, remediation, verification, rollback,
        # analysis/simulation/approval state changes): at most one runs at a time; a concurrent request gets a 409
        # naming the running operation instead of waiting minutes. Re-entrant for the owning thread.
        self._op_lock = threading.Lock()
        self._op_meta = threading.Lock()
        self._op_owner: int | None = None
        self._op_depth = 0
        self.current_operation: dict | None = None
        # Process-local thread guard (inside the persisted LabWorkflowReservationRow): blocks other threads between stages without holding the
        # operation lock during evidence waits. Evidence ingestion and read-only discovery do not use this lease.
        self._workflow_owner: int | None = None
        self._workflow_depth = 0
        self._workflow_reserved = False
        self.current_workflow: dict | None = None
        self.operation_wait_seconds = 2.0
        self._disc_seq = 0  # discovery start order
        self._cached_seq = 0  # start order of the cached environment
        self.monitor = {
            "source": "fixture-replay" if settings.is_fixture else "sqs",
            "connected": settings.is_fixture, "last_event_time": None, "last_received_at": None,
            "last_error": None, "events_ingested": 0, "messages_received": 0,
            "note": "Fixture mode replays prerecorded CloudTrail-format events." if settings.is_fixture
            else "EventBridge -> SQS delivery is near-real-time (typically minutes), not instantaneous.",
        }
        self.consumer = None
        self.log_poller = None
        # (action, resource ARN) pairs AWS's policy simulator reported as denied by organization SCPs. Used when the
        # account cannot read its SCPs directly, so the model still respects the guardrails AWS actually enforces.
        self._scp_denials_by_env: dict[str, set[tuple[str, str]]] = {}
        self._guardrail_cache_by_env: dict[str, dict[str, dict]] = {}
        self.learned_networks: set[str] = set()  # auto mode: operator networks learned from CloudTrail
        self.learned_networks_loaded = False
        self.monitor_not_before = None  # fresh database: ignore live history from before the first start

    @property
    def scp_denials(self) -> set[tuple[str, str]]:
        return self._scp_denials_by_env.setdefault(self.settings.environment_id, set())

    @scp_denials.setter
    def scp_denials(self, value: set[tuple[str, str]]) -> None:
        self._scp_denials_by_env[self.settings.environment_id] = set(value)

    @property
    def guardrail_cache(self) -> dict[str, dict]:
        return self._guardrail_cache_by_env.setdefault(self.settings.environment_id, {})

    @guardrail_cache.setter
    def guardrail_cache(self, value: dict[str, dict]) -> None:
        self._guardrail_cache_by_env[self.settings.environment_id] = dict(value)

    @contextmanager
    def exclusive(self, operation: str):
        """Exclusive ownership of a mutating workflow (see __init__). Raises 409 operation_in_progress when another
        thread owns it; nested use by the owning thread is allowed."""
        me = threading.get_ident()
        with self._op_meta:
            nested = self._op_owner == me
            if nested:
                self._op_depth += 1
        if not nested:
            if not self._op_lock.acquire(timeout=self.operation_wait_seconds):
                cur = dict(self.current_operation or {})
                raise ServiceError(409, "operation_in_progress",
                                   f"another operation is in progress ({cur.get('operation', 'unknown')} since {cur.get('since')}); "
                                   "wait for it to finish, then retry", {"current_operation": cur})
            with self._op_meta:
                blocked = self._workflow_owner is not None and (self._workflow_reserved or self._workflow_owner != me)
                current = dict(self.current_workflow or {}) if blocked else None
                if not blocked:
                    self._op_owner, self._op_depth = me, 1
                    self.current_operation = {"operation": operation, "since": utcnow().isoformat()}
            if blocked:
                self._op_lock.release()
                raise ServiceError(409, "workflow_in_progress", "Another workflow owns the lab; wait for it to finish.",
                                   {"current_workflow": current})
        try:
            yield
        finally:
            with self._op_meta:
                self._op_depth -= 1
                release = self._op_depth == 0
                if release:
                    self._op_owner, self.current_operation = None, None
            if release:
                self._op_lock.release()

    @contextmanager
    def workflow_ownership(self, workflow_id: str, *, adopt_reserved: bool = False):
        """Reserve mutation ownership across stages without locking ingestion or discovery.

        This lease is process-local. A multi-process deployment needs a shared lease before using it for live work.
        The worker must persist interruption state and release ownership on every exit.
        """
        if not workflow_id:
            raise ValueError("workflow_id is required")
        me = threading.get_ident()
        if adopt_reserved:
            if not self._op_lock.acquire(timeout=self.operation_wait_seconds):
                raise ServiceError(409, "operation_in_progress", "The workflow could not acquire its reserved ownership.")
            try:
                with self._op_meta:
                    if not self._workflow_reserved or not self.current_workflow or self.current_workflow["workflow_id"] != workflow_id:
                        raise ServiceError(409, "workflow_reservation_invalid", "The workflow reservation is not available.")
                    self._workflow_owner, self._workflow_depth, self._workflow_reserved = me, 1, False
            finally:
                self._op_lock.release()
        else:
            with self.exclusive("workflow.acquire"):
                with self._op_meta:
                    if self._workflow_owner == me:
                        if self.current_workflow["workflow_id"] != workflow_id:
                            raise ServiceError(409, "workflow_in_progress", "A different workflow already owns the lab.")
                        self._workflow_depth += 1
                    else:
                        self._workflow_owner, self._workflow_depth = me, 1
                        self.current_workflow = {"workflow_id": workflow_id, "since": utcnow().isoformat()}
        try:
            yield
        finally:
            with self._op_meta:
                if self._workflow_owner != me:
                    raise RuntimeError("workflow ownership lost")
                self._workflow_depth -= 1
                if self._workflow_depth == 0:
                    self._workflow_owner, self.current_workflow = None, None

    def reserve_workflow(self, workflow_id: str) -> None:
        """Reserve ownership while the calling thread holds an exclusive start operation."""
        with self._op_meta:
            if not workflow_id or self._op_owner != threading.get_ident() or self._workflow_owner is not None:
                raise ServiceError(409, "workflow_reservation_invalid", "Workflow ownership cannot be reserved.")
            self._workflow_owner, self._workflow_depth, self._workflow_reserved = threading.get_ident(), 0, True
            self.current_workflow = {"workflow_id": workflow_id, "since": utcnow().isoformat()}

    def cancel_workflow_reservation(self, workflow_id: str) -> None:
        """Drop only an unclaimed reservation; never revoke a running worker's lease."""
        with self._op_meta:
            if self._workflow_reserved and self.current_workflow and self.current_workflow["workflow_id"] == workflow_id:
                self._workflow_owner, self._workflow_depth, self._workflow_reserved = None, 0, False
                self.current_workflow = None

    def _discover(self) -> tuple[int, Environment]:
        with self.lock:
            self._disc_seq += 1
            seq = self._disc_seq
        env = self.adapter.discover()  # dozens of AWS calls: never under the lock
        self._apply_observed_scps(env)
        return seq, env

    def environment_unlocked(self) -> Environment:
        """Fresh discovery for background checks (drift) WITHOUT holding any lock during the AWS calls.

        The result is cached only if no discovery that STARTED later has already been cached, so a slow background read
        never overwrites newer state."""
        seq, env = self._discover()
        with self.lock:
            if seq > self._cached_seq:
                self._env, self._cached_seq = env, seq
                self._env_gen += 1
                self.last_discovery_error = None
        return env

    def environment(self, fresh: bool = False) -> Environment:
        if not fresh and self._env is not None:
            return self._env
        try:
            seq, env = self._discover()
        except Exception as exc:  # noqa: BLE001
            self.last_discovery_error = f"{type(exc).__name__}: {exc}"[:400]
            log.warning("discovery failed: %s", self.last_discovery_error)
            raise ServiceError(503, "discovery_failed", "Environment discovery failed; no result is reported as successful.",
                               {"error": self.last_discovery_error}) from exc
        with self.lock:
            if seq > self._cached_seq:
                self._env, self._cached_seq = env, seq
                self._env_gen += 1
            self.last_discovery_error = None
        return env  # the caller always gets the state it just discovered

    def _apply_observed_scps(self, env) -> None:
        from ..schemas import Policy

        if env.scps or not self.scp_denials:
            return  # real SCPs were readable, or nothing observed
        statements = [{"Sid": "ObservedAllow", "Effect": "Allow", "Action": "*", "Resource": "*"}]
        statements += [{"Sid": f"ObservedOrgDeny{i}", "Effect": "Deny", "Action": [a], "Resource": [r]}
                       for i, (a, r) in enumerate(sorted(self.scp_denials))]
        env.scps = [Policy(name="scp:observed-via-iam-policy-simulator", kind="managed", document={"Statement": statements})]
        if env.guardrail_visibility == "unavailable":
            env.guardrail_visibility = "observed_only"
        env.advisories.append(f"{len(self.scp_denials)} organization SCP denial(s) observed via the IAM policy simulator are "
                              "modelled as an account guardrail (other SCP restrictions may exist)")

    def revision(self, fresh: bool = True) -> str:
        return environment_revision(self.environment(fresh=fresh))

    def status(self) -> dict:
        env = self._env
        aws_status = "not_applicable"
        if not self.settings.is_fixture:
            aws_status = "connected" if env is not None and self.last_discovery_error is None else "disconnected"
        return {
            "app": self.settings.app_name, "mode": self.settings.mode, "dry_run": self.settings.dry_run,
            "execution": "fixture (simulated lab state)" if self.settings.is_fixture else ("dry-run" if self.settings.dry_run else "LIVE"),
            "aws_connection": aws_status, "last_discovery": env.discovered_at.isoformat() if env and env.discovered_at else None,
            "last_discovery_error": self.last_discovery_error, "environment_revision": environment_revision(env) if env else None,
            "monitoring": dict(self.monitor), "server_time": utcnow().isoformat(), "config": self.settings.public_dict(),
            "execution_mode": self.execution_mode(env), "current_operation": self.current_operation,
            "guardrail_visibility": getattr(env, "guardrail_visibility", None) if env else None,
            "discovery_advisories": list(getattr(env, "advisories", []) or []) if env else [],
            "identity": self.identity_status(),
        }

    def execution_mode(self, env=None) -> dict:
        """Strictly two canonical execution modes: 'fixture' (Fixture) or 'aws' (Live AWS)."""
        env = env if env is not None else self._env
        if self.settings.is_fixture:
            return {
                "id": "fixture",
                "label": "Fixture",
                "changes_aws": False,
                "aws_connection": "not_applicable",
                "dry_run_blocked": False,
                "detail": "Offline simulated lab state and fixture events; zero AWS calls or credentials used.",
            }
        disconnected = env is None or self.last_discovery_error is not None
        ident = self.identity_status()
        id_failed = ident.get("status") in ("FAIL", "UNKNOWN") and ident.get("checked")
        dry_blocked = bool(self.settings.dry_run)
        if disconnected or id_failed:
            detail = "AWS discovery or principal validation is unavailable; execution is blocked until connection recovers."
        elif dry_blocked:
            detail = "AEGIS_DRY_RUN=true fails closed in Live AWS mode; set AEGIS_DRY_RUN=false after verifying safety setup."
        else:
            detail = "Authorized operations change real lab configuration in the allowlisted AWS account."
        return {
            "id": "aws",
            "label": "Live AWS",
            "changes_aws": not (disconnected or id_failed or dry_blocked),
            "aws_connection": "disconnected" if (disconnected or id_failed) else "connected",
            "dry_run_blocked": dry_blocked,
            "detail": detail,
        }

    def identity_status(self) -> dict:
        """Cached operator-identity validation (refreshed by monitoring health / live gates); never credentials."""
        cached = getattr(self.adapter, "_operator_check", None)
        if self.settings.is_fixture or not hasattr(self.adapter, "validate_operator"):
            return {"status": "NOT_APPLICABLE", "checked": False}
        if not cached:
            return {"status": "UNKNOWN", "checked": False, "detail": "operator identity not validated yet"}
        checked_at, result = cached
        return {"status": result["status"], "checked": True, "detail": result["detail"], "caller_arn": result.get("caller_arn"),
                "age_seconds": round(time.monotonic() - checked_at)}


_runtime: Runtime | None = None


def set_runtime(rt: Runtime | None) -> None:
    global _runtime
    _runtime = rt


def get_runtime() -> Runtime:
    if _runtime is None:
        raise RuntimeError("runtime not initialised")
    return _runtime
