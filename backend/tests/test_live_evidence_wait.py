import threading

import pytest

from app.services.live_evidence_wait import wait_for_evidence


class FakeClock:
    def __init__(self):
        self.now = 0
        self.waits = []

    def clock(self):
        return self.now

    def wait(self, seconds):
        self.waits.append(seconds)
        self.now += seconds


def test_waits_for_live_evidence_without_retrying_activity():
    clock = FakeClock()
    checks = iter([{"ready": False, "reason": "detection_pending"},
                   {"ready": False, "reason": "activity_events_pending", "matched_count": 1, "expected_count": 2},
                   {"ready": True, "reason": "live_detection_evidence_present"}])
    progress = []
    result = wait_for_evidence("scenario", "run", timeout_seconds=10, poll_seconds=2, _clock=clock.clock,
                               _wait=clock.wait, _check=lambda *_: next(checks), on_progress=progress.append)
    assert result["status"] == "READY" and len(progress) == 3 and clock.waits == [2, 2]


def test_timeout_is_bounded_and_preserves_last_check():
    clock = FakeClock()
    result = wait_for_evidence("scenario", "run", timeout_seconds=65, poll_seconds=100, _clock=clock.clock,
                               _wait=clock.wait, _check=lambda *_: {"ready": False, "reason": "detection_pending"})
    assert result["status"] == "TIMED_OUT" and result["last_check"]["reason"] == "detection_pending"
    assert clock.waits == [60, 5]


@pytest.mark.parametrize("reason", ["active_aws_run_required", "complete_activity_required", "activity_request_ids_required",
                                     "matching_detection_required", "supporting_event_ids_required", "new_unknown_reason"])
def test_terminal_and_unknown_reasons_stop_without_waiting(reason):
    clock = FakeClock()
    result = wait_for_evidence("scenario", "run", timeout_seconds=5, poll_seconds=1, _clock=clock.clock,
                               _wait=clock.wait, _check=lambda *_: {"ready": False, "reason": reason})
    assert result["status"] == "BLOCKED" and result["reason"] == reason and not clock.waits


def test_cancellation_and_check_failure_stop():
    cancel = threading.Event()
    cancel.set()
    assert wait_for_evidence("scenario", "run", timeout_seconds=2, poll_seconds=1, cancelled=cancel)["status"] == "CANCELLED"
    def fail(*_):
        raise RuntimeError("database unavailable")
    assert wait_for_evidence("scenario", "run", timeout_seconds=2, poll_seconds=1, _check=fail)["reason"] == "evidence_check_failed"


def test_result_after_deadline_is_never_accepted():
    clock = FakeClock()
    def slow_check(*_):
        clock.now += 2
        return {"ready": True, "reason": "live_detection_evidence_present"}
    result = wait_for_evidence("scenario", "run", timeout_seconds=1, poll_seconds=1, _clock=clock.clock, _check=slow_check)
    assert result["status"] == "TIMED_OUT"


def test_authorization_expiry_stops_wait_even_if_evidence_is_ready():
    checks = iter([True, False])
    result = wait_for_evidence("scenario", "run", timeout_seconds=3, poll_seconds=1,
                               authorization_check=lambda: next(checks),
                               _check=lambda *_: {"ready": True, "reason": "live_detection_evidence_present"})
    assert result["status"] == "BLOCKED" and result["reason"] == "authorization_invalid"


def test_unavailable_authorization_check_fails_closed():
    def fail():
        raise RuntimeError("cannot read authorization")
    result = wait_for_evidence("scenario", "run", timeout_seconds=3, poll_seconds=1, authorization_check=fail)
    assert result["status"] == "FAILED" and result["reason"] == "authorization_check_failed"


def test_invalid_observation_configuration_rejected(settings):
    from app.config import ConfigError

    settings.live_evidence_timeout_seconds = 0
    with pytest.raises(ConfigError, match="must be positive"):
        settings.validate()


@pytest.mark.parametrize("timeout,interval", [(0, 1), (1, 0), (float("nan"), 1), (1, float("inf")), (True, 1)])
def test_invalid_durations_rejected(timeout, interval):
    with pytest.raises(ValueError):
        wait_for_evidence("scenario", "run", timeout_seconds=timeout, poll_seconds=interval)


def test_classification_mismatch_waits_only_while_activity_is_incomplete():
    from app.services.live_evidence_wait import wait_for_evidence

    results = iter([
        {"ready": False, "reason": "detection_classification_mismatch", "matched_count": 2, "expected_count": 3},
        {"ready": True, "reason": "live_detection_evidence_present", "matched_count": 3, "expected_count": 3},
    ])
    out = wait_for_evidence("s", "r", timeout_seconds=10, poll_seconds=0.01, _check=lambda *_: next(results), _wait=lambda _s: None)
    assert out["status"] == "READY"
    final = {"ready": False, "reason": "detection_classification_mismatch", "matched_count": 3, "expected_count": 3}
    out = wait_for_evidence("s", "r", timeout_seconds=10, poll_seconds=0.01, _check=lambda *_: final, _wait=lambda _s: None)
    assert out["status"] == "BLOCKED" and out["reason"] == "detection_classification_mismatch"
