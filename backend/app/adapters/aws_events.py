"""EventBridge -> SQS event source: envelope parsing and a single background consumer."""
from __future__ import annotations

import json
import logging
import threading
from typing import Callable

log = logging.getLogger("aegistwin.events")


class EnvelopeError(ValueError):
    pass


def parse_envelope(body: str, expected_account: str) -> dict:
    """Return the CloudTrail record carried in an EventBridge envelope delivered to SQS."""
    try:
        env = json.loads(body)
    except ValueError as exc:
        raise EnvelopeError("message body is not JSON") from exc
    detail = env.get("detail")
    if not isinstance(detail, dict) or "eventID" not in detail or "eventName" not in detail:
        raise EnvelopeError("not an EventBridge CloudTrail envelope")
    if env.get("account") != expected_account:
        raise EnvelopeError(f"event from unexpected account {env.get('account')}")
    if not str(env.get("detail-type", "")).startswith("AWS API Call via CloudTrail") and \
            env.get("detail-type") != "AWS Service Event via CloudTrail":
        raise EnvelopeError(f"unexpected detail-type {env.get('detail-type')}")
    detail.setdefault("recipientAccountId", env.get("account"))
    return detail


class SqsConsumer:
    """Long-polling consumer. One instance per process; deletes only after processing or durable failure record."""

    _running_lock = threading.Lock()

    def __init__(self, sqs_client, queue_url: str, expected_account: str,
                 handle_records: Callable[[list[dict]], None], record_failure: Callable[[str, str], None],
                 status: dict, batch_size: int = 10, wait_seconds: int = 20):
        self.sqs = sqs_client
        self.queue_url = queue_url
        self.expected_account = expected_account
        self.handle_records = handle_records
        self.record_failure = record_failure
        self.status = status
        self.batch_size = batch_size
        self.wait_seconds = wait_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._owns_lock = False

    def poll_once(self) -> int:
        resp = self.sqs.receive_message(QueueUrl=self.queue_url, MaxNumberOfMessages=self.batch_size,
                                        WaitTimeSeconds=self.wait_seconds)
        messages = resp.get("Messages", [])
        records, deletable = [], []
        for m in messages:
            try:
                records.append(parse_envelope(m["Body"], self.expected_account))
                deletable.append(m)
            except EnvelopeError as exc:
                self.record_failure(m.get("MessageId", "?"), str(exc))  # durable record, then safe to delete
                deletable.append(m)
        if records:
            self.handle_records(records)  # raises on temporary failure -> messages stay for retry
        for m in deletable:
            self.sqs.delete_message(QueueUrl=self.queue_url, ReceiptHandle=m["ReceiptHandle"])
        return len(messages)

    def _run(self):
        while not self._stop.is_set():
            try:
                n = self.poll_once()
                self.status.update(connected=True, last_error=None)
                self.status["messages_received"] = self.status.get("messages_received", 0) + n
            except Exception as exc:  # noqa: BLE001 - keep consumer alive, report status honestly
                log.warning("sqs poll failed: %s", type(exc).__name__)
                self.status.update(connected=False, last_error=f"{type(exc).__name__}: {exc}"[:300])
                self._stop.wait(10)

    def start(self) -> bool:
        if not SqsConsumer._running_lock.acquire(blocking=False):
            return False  # a worker is already running
        self._owns_lock = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aegistwin-sqs", daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.wait_seconds + 5)
        if self._owns_lock:  # only the worker that acquired the lock may release it
            self._owns_lock = False
            SqsConsumer._running_lock.release()
