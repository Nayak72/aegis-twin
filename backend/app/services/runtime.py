"""Process-wide runtime: settings, lab adapter, cached environment and monitoring status."""
from __future__ import annotations

import logging
import threading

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
        self.lock = threading.RLock()  # serialises mutating workflows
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
        self.scp_denials: set[tuple[str, str]] = set()
        self.guardrail_cache: dict[str, dict] = {}  # environment revision -> guardrail sweep result
        self.learned_networks: set[str] = set()  # auto mode: operator networks learned from CloudTrail
        self.learned_networks_loaded = False
        self.monitor_not_before = None  # fresh database: ignore live history from before the first start

    def environment_unlocked(self) -> Environment:
        """Fresh discovery for background checks (drift) WITHOUT holding the workflow lock.

        Discovery makes dozens of AWS calls; holding the lock for it made approvals, executions and lab resets wait
        behind the 60-second drift tick (minutes when a connection stalled). The result is cached only if no workflow
        refreshed the environment in the meantime, so a background read never overwrites newer state.
        """
        gen = self._env_gen
        env = self.adapter.discover()
        self._apply_observed_scps(env)
        with self.lock:
            if self._env_gen == gen:
                self._env = env
                self._env_gen += 1
                self.last_discovery_error = None
        return env

    def environment(self, fresh: bool = False) -> Environment:
        with self.lock:
            if fresh or self._env is None:
                try:
                    self._env = self.adapter.discover()
                    self._env_gen += 1
                    self._apply_observed_scps(self._env)
                    self.last_discovery_error = None
                except Exception as exc:  # noqa: BLE001
                    self.last_discovery_error = f"{type(exc).__name__}: {exc}"[:400]
                    log.warning("discovery failed: %s", self.last_discovery_error)
                    raise ServiceError(503, "discovery_failed", "Environment discovery failed; no result is reported as successful.",
                                       {"error": self.last_discovery_error}) from exc
            return self._env

    def _apply_observed_scps(self, env) -> None:
        from ..schemas import Policy

        if env.scps or not self.scp_denials:
            return  # real SCPs were readable, or nothing observed
        statements = [{"Sid": "ObservedAllow", "Effect": "Allow", "Action": "*", "Resource": "*"}]
        statements += [{"Sid": f"ObservedOrgDeny{i}", "Effect": "Deny", "Action": [a], "Resource": [r]}
                       for i, (a, r) in enumerate(sorted(self.scp_denials))]
        env.scps = [Policy(name="scp:observed-via-iam-policy-simulator", kind="managed", document={"Statement": statements})]
        env.warnings.append(f"{len(self.scp_denials)} organization SCP denial(s) observed via the IAM policy simulator are "
                            "modelled as an account guardrail")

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
        }


_runtime: Runtime | None = None


def set_runtime(rt: Runtime | None) -> None:
    global _runtime
    _runtime = rt


def get_runtime() -> Runtime:
    if _runtime is None:
        raise RuntimeError("runtime not initialised")
    return _runtime
