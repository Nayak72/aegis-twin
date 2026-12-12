"""An isolated in-memory copy of AWS discovery, for building a future rehearsal workflow.

This object deliberately holds no AWS client or live adapter. It cannot send calls to AWS, persist
credentials, execute scenario activity, or claim that simulated changes were applied remotely.
"""
from __future__ import annotations

from threading import RLock

from ..core.changes import apply_ops, environment_revision
from ..schemas import ChangeOp, Environment


class RehearsalEnvironment:
    """Atomic model changes on a private copy; each caller receives its own independent copy."""

    def __init__(self, discovered: Environment, *, account_id: str, region: str):
        if discovered.mode != "aws":
            raise ValueError("rehearsal requires an AWS discovery snapshot")
        if not discovered.discovery_complete:
            raise ValueError("rehearsal cannot treat incomplete discovery as a baseline")
        if discovered.account_id != account_id or discovered.region != region:
            raise ValueError("discovered account or region does not match the rehearsal scope")
        self._lock = RLock()
        self._env = discovered.model_copy(deep=True)
        self.source_revision = environment_revision(discovered)

    def snapshot(self) -> Environment:
        with self._lock:
            return self._env.model_copy(deep=True)

    def apply(self, ops: list[ChangeOp]) -> Environment:
        """Change the private model only; a failed operation leaves the prior state untouched."""
        with self._lock:
            candidate = apply_ops(self._env, [op.model_copy(deep=True) for op in ops])
            self._env = candidate
            return candidate.model_copy(deep=True)
