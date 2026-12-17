"""Bounded, read-only evidence polling for a future live workflow worker.

This helper does not own the runtime mutation lock, start cloud work or grant
authorization. Its caller must separately own the workflow and recheck state
and authorization at the eventual mutation boundary.
"""
from __future__ import annotations

import math
import threading
import time

from . import live_evidence_gate

WAITABLE_REASONS = frozenset({"detection_pending", "activity_events_pending", "live_attributed_support_required"})
# A partial detection can be classified differently while out-of-order evidence is still arriving (Scenario 2:
# role-session reads before their AssumeRole). These are waitable ONLY while the run's own activity requests are not
# all correlated yet; once every request has arrived the mismatch is final and blocks.
TRANSIENT_WHILE_INCOMPLETE = frozenset({"detection_classification_mismatch", "matching_detection_required"})


def _waitable(result: dict) -> bool:
    if result["reason"] in WAITABLE_REASONS:
        return True
    if result["reason"] in TRANSIENT_WHILE_INCOMPLETE:
        matched, expected = result.get("matched_count"), result.get("expected_count")
        return isinstance(matched, int) and isinstance(expected, int) and matched < expected
    return False


def wait_for_evidence(scenario_id: str, run_id: str, *, timeout_seconds: float, poll_seconds: float,
                      cancelled: threading.Event | None = None, on_progress=None, authorization_check=None,
                      _check=None, _clock=None, _wait=None) -> dict:
    """Poll until ready, cancelled, blocked, timed out or a read fails.

    A process restart must not resume an uncertain mutation. The worker that
    uses this helper must persist its own stage and reconcile interruptions.
    """
    for value in (timeout_seconds, poll_seconds):
        if isinstance(value, bool) or not isinstance(value, (float, int)) or not math.isfinite(value) or value <= 0:
            raise ValueError("timeout and poll interval must be finite positive numbers")
    if not scenario_id or not run_id:
        raise ValueError("scenario and run identifiers are required")
    check = _check or live_evidence_gate.readiness
    clock = _clock or time.monotonic
    cancel = cancelled if cancelled is not None else threading.Event()
    wait = _wait or cancel.wait
    deadline = clock() + timeout_seconds
    previous = None
    while True:
        if cancel.is_set():
            return {"status": "CANCELLED", "reason": "wait_cancelled"}
        if clock() >= deadline:
            return {"status": "TIMED_OUT", "reason": "evidence_timeout", "last_check": previous}
        try:
            if authorization_check is not None and authorization_check() is not True:
                return {"status": "BLOCKED", "reason": "authorization_invalid"}
        except Exception:  # noqa: BLE001 - an unverifiable authorization cannot grant a live action
            return {"status": "FAILED", "reason": "authorization_check_failed"}
        try:
            result = check(scenario_id, run_id)
            if not isinstance(result, dict) or not isinstance(result.get("ready"), bool) or not isinstance(result.get("reason"), str):
                return {"status": "FAILED", "reason": "invalid_readiness_result"}
            if result["ready"] != (result["reason"] == "live_detection_evidence_present"):
                return {"status": "FAILED", "reason": "invalid_readiness_result"}
            if clock() >= deadline:
                return {"status": "TIMED_OUT", "reason": "evidence_timeout", "last_check": result}
            if on_progress is not None and result != previous:
                on_progress(result)
        except Exception:  # noqa: BLE001 - uncertainty must stop the worker, without retrying mutations
            return {"status": "FAILED", "reason": "evidence_check_failed"}
        previous = result
        if cancel.is_set():
            return {"status": "CANCELLED", "reason": "wait_cancelled"}
        if clock() >= deadline:
            return {"status": "TIMED_OUT", "reason": "evidence_timeout", "last_check": result}
        try:
            if authorization_check is not None and authorization_check() is not True:
                return {"status": "BLOCKED", "reason": "authorization_invalid", "last_check": result}
        except Exception:  # noqa: BLE001 - an unverifiable authorization cannot grant a live action
            return {"status": "FAILED", "reason": "authorization_check_failed"}
        if result["ready"]:
            return {"status": "READY", "readiness": result}
        if not _waitable(result):
            return {"status": "BLOCKED", "reason": result["reason"], "last_check": result}
        wait(min(poll_seconds, deadline - clock(), 60.0))
