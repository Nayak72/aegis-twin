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

    def environment(self, fresh: bool = False) -> Environment:
        with self.lock:
            if fresh or self._env is None:
                try:
                    self._env = self.adapter.discover()
                    self.last_discovery_error = None
                except Exception as exc:  # noqa: BLE001
                    self.last_discovery_error = f"{type(exc).__name__}: {exc}"[:400]
                    log.warning("discovery failed: %s", self.last_discovery_error)
                    raise ServiceError(503, "discovery_failed", "Environment discovery failed; no result is reported as successful.",
                                       {"error": self.last_discovery_error}) from exc
            return self._env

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
