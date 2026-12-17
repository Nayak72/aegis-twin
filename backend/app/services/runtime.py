"""Process-wide runtime: settings, Firebase Spark / Fixture adapter, cached environment and monitoring status."""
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
        self._env_gen = 0
        self.last_discovery_error: str | None = None
        self.lock = threading.RLock()
        self._op_lock = threading.Lock()
        self._op_meta = threading.Lock()
        self._op_owner: int | None = None
        self._op_depth = 0
        self.current_operation: dict | None = None
        self._workflow_owner: int | None = None
        self._workflow_depth = 0
        self._workflow_reserved = False
        self.current_workflow: dict | None = None
        self.operation_wait_seconds = 2.0
        self._disc_seq = 0
        self._cached_seq = 0
        self.monitor = {
            "source": "fixture_simulation" if settings.is_fixture else "firebase_cloud_response+local_document_service",
            "connected": True,
            "last_event_time": None,
            "last_received_at": None,
            "last_error": None,
            "events_ingested": 0,
            "messages_received": 0,
            "backlog_count": 0,
            "note": (
                "Offline Fixture mode replays local Firebase-oriented scenarios without network requests."
                if settings.is_fixture
                else "Collects actual Firebase Auth/Firestore HTTP outcomes and locally hosted Document Service telemetry (not Google Cloud Audit Logs)."
            ),
        }
        self.consumer = None
        self.log_poller = None
        self.learned_networks: set[str] = set()
        self.learned_networks_loaded = False
        self.guardrail_cache: dict[str, dict] = {}
        self.monitor_not_before = None

    @contextmanager
    def exclusive(self, operation: str):
        me = threading.get_ident()
        with self._op_meta:
            nested = self._op_owner == me
            if nested:
                self._op_depth += 1
        if not nested:
            if not self._op_lock.acquire(timeout=self.operation_wait_seconds):
                cur = dict(self.current_operation or {})
                raise ServiceError(
                    409,
                    "operation_in_progress",
                    f"another operation is in progress ({cur.get('operation', 'unknown')} since {cur.get('since')}); wait for it to finish, then retry",
                    {"current_operation": cur},
                )
            with self._op_meta:
                blocked = self._workflow_owner is not None and (self._workflow_reserved or self._workflow_owner != me)
                current = dict(self.current_workflow or {}) if blocked else None
                if not blocked:
                    self._op_owner, self._op_depth = me, 1
                    self.current_operation = {"operation": operation, "since": utcnow().isoformat()}
            if blocked:
                self._op_lock.release()
                raise ServiceError(
                    409,
                    "workflow_in_progress",
                    "Another workflow owns the lab; wait for it to finish.",
                    {"current_workflow": current},
                )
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
        with self._op_meta:
            if not workflow_id or self._op_owner != threading.get_ident() or self._workflow_owner is not None:
                raise ServiceError(409, "workflow_reservation_invalid", "Workflow ownership cannot be reserved.")
            self._workflow_owner, self._workflow_depth, self._workflow_reserved = threading.get_ident(), 0, True
            self.current_workflow = {"workflow_id": workflow_id, "since": utcnow().isoformat()}

    def cancel_workflow_reservation(self, workflow_id: str) -> None:
        with self._op_meta:
            if self._workflow_reserved and self.current_workflow and self.current_workflow["workflow_id"] == workflow_id:
                self._workflow_owner, self._workflow_depth, self._workflow_reserved = None, 0, False
                self.current_workflow = None

    def _discover(self) -> tuple[int, Environment]:
        with self.lock:
            self._disc_seq += 1
            seq = self._disc_seq
        env = self.adapter.discover()
        return seq, env

    def environment_unlocked(self) -> Environment:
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
        except ServiceError as exc:
            # A local quota refusal happens before contacting Firebase. Keep the
            # last connection state, but never return a cached result as fresh.
            if exc.code != "spark_quota_exceeded":
                self.last_discovery_error = exc.message[:400]
            raise
        except Exception as exc:  # noqa: BLE001
            self.last_discovery_error = f"{type(exc).__name__}: {exc}"[:400]
            log.warning("discovery failed: %s", self.last_discovery_error)
            raise ServiceError(
                503,
                "discovery_failed",
                "Firebase environment discovery failed; no result is reported as successful.",
                {"error": self.last_discovery_error},
            ) from exc
        with self.lock:
            if seq > self._cached_seq:
                self._env, self._cached_seq = env, seq
                self._env_gen += 1
            self.last_discovery_error = None
        return env

    def revision(self, fresh: bool = True) -> str:
        return environment_revision(self.environment(fresh=fresh))

    def status(self) -> dict:
        env = self._env
        cloud_status = "not_applicable"
        if not self.settings.is_fixture:
            cloud_status = "connected" if env is not None and self.last_discovery_error is None else "disconnected"
        quota = self.adapter.quota_status() if hasattr(self.adapter, "quota_status") else None
        return {
            "app": self.settings.app_name,
            "provider": "firebase",
            "mode": self.settings.mode,
            "dry_run": self.settings.dry_run,
            "execution": "fixture (simulated lab state)" if self.settings.is_fixture else ("dry-run" if self.settings.dry_run else "LIVE FIREBASE SPARK"),
            "cloud_connection": cloud_status,
            "last_discovery": env.discovered_at.isoformat() if env and env.discovered_at else None,
            "last_discovery_error": self.last_discovery_error,
            "environment_revision": environment_revision(env) if env else None,
            "monitoring": dict(self.monitor),
            "quota": quota,
            "server_time": utcnow().isoformat(),
            "config": self.settings.public_dict(),
            "execution_mode": self.execution_mode(env),
            "current_operation": self.current_operation,
            "guardrail_visibility": getattr(env, "guardrail_visibility", None) if env else None,
            "discovery_advisories": list(getattr(env, "advisories", []) or []) if env else [],
            "identity": self.identity_status(),
        }

    def execution_mode(self, env=None) -> dict:
        """Strictly two canonical execution modes: 'fixture' (Fixture) or 'firebase' (Live Firebase)."""
        env = env if env is not None else self._env
        if self.settings.is_fixture:
            return {
                "id": "fixture",
                "label": "Fixture",
                "provider": "firebase",
                "changes_cloud": False,
                "cloud_connection": "not_applicable",
                "dry_run_blocked": False,
                "detail": "Offline Firebase Spark simulation and local fixture datasets; zero network calls or credentials used.",
            }
        disconnected = env is None or self.last_discovery_error is not None
        ident = self.identity_status()
        id_failed = ident.get("status") in ("FAIL", "UNKNOWN") and ident.get("checked")
        dry_blocked = bool(self.settings.dry_run)
        if disconnected or id_failed:
            detail = "Firebase Spark discovery or ADC operator verification is unavailable; execution is blocked until connected."
        elif dry_blocked:
            detail = "AEGIS_DRY_RUN=true fails closed in Live Firebase mode; set AEGIS_DRY_RUN=false after verifying Firebase prerequisites."
        else:
            detail = "Authorized operations mutate synthetic lab state strictly within Firebase Spark project aegistwin-firebase-lab (billing disabled)."
        return {
            "id": "firebase",
            "label": "Live Firebase",
            "provider": "firebase",
            "changes_cloud": not (disconnected or id_failed or dry_blocked),
            "cloud_connection": "disconnected" if (disconnected or id_failed) else "connected",
            "dry_run_blocked": dry_blocked,
            "detail": detail,
        }

    def identity_status(self) -> dict:
        cached = getattr(self.adapter, "_operator_check", None)
        if self.settings.is_fixture or not hasattr(self.adapter, "validate_operator"):
            return {"status": "NOT_APPLICABLE", "checked": False}
        if not cached:
            return {"status": "UNKNOWN", "checked": False, "detail": "Firebase ADC principal identity not validated yet"}
        checked_at, result = cached
        return {
            "status": result["status"],
            "checked": True,
            "detail": result["detail"],
            "caller_principal": result.get("principal") or result.get("caller_principal"),
            "project_id": result.get("project_id"),
            "plan": result.get("plan", "spark"),
            "age_seconds": round(time.monotonic() - checked_at),
        }


_runtime: Runtime | None = None


def set_runtime(rt: Runtime | None) -> None:
    global _runtime
    _runtime = rt


def get_runtime() -> Runtime:
    if _runtime is None:
        raise RuntimeError("runtime not initialised")
    return _runtime
