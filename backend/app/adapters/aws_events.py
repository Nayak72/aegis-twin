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


class CloudTrailLogPoller:
    """Second event source: reads global-service events (IAM, global STS) from the trail's S3 log files.

    EventBridge only receives IAM events in us-east-1. When the lab runs elsewhere (e.g. an organization SCP restricts
    it to one region), a multi-region trail still writes those events to its bucket under
    AWSLogs/<account>/CloudTrail/<region>/YYYY/MM/DD/. Delivery is typically 5-15 minutes behind real time.
    Deduplication by eventID in the ingestion pipeline makes overlap with the EventBridge path harmless.

    Restart-safe and bounded:
    * a checkpoint (last key per day prefix + recently processed keys) is loaded at start and saved only after a file's
      records were processed successfully, so restarts neither re-read the day's history nor skip a failed file;
    * listing resumes OVERLAP before the last processed file's delivery minute (CloudTrail keys embed it), and keys
      already processed are skipped, so a file delivered late within the same minutes is still read;
    * files are processed in key (delivery-time) order and a processing failure stops the cycle, so the checkpoint never
      advances past a file that was not processed (it is retried next cycle);
    * files written before monitoring started (minus the overlap) are skipped without being downloaded.
    """

    GLOBAL_SOURCES = {"iam.amazonaws.com", "sts.amazonaws.com"}
    MAX_PROCESSED_KEYS = 5000
    MAX_CATCHUP_DAYS = 7

    def __init__(self, s3_client, bucket: str, account: str, regions: list[str], handle_records: Callable[[list[dict]], None],
                 status: dict, interval_seconds: int = 60, extra_tick: Callable[[], None] | None = None, now=None,
                 load_checkpoint: Callable[[], dict | None] | None = None, save_checkpoint: Callable[[dict], None] | None = None,
                 not_before: Callable[[], object] | None = None, overlap_seconds: int = 900):
        import datetime as _dt

        self.s3 = s3_client
        self.bucket = bucket
        self.account = account
        self.regions = regions
        self.handle_records = handle_records
        self.status = status
        self.interval = interval_seconds
        self.extra_tick = extra_tick
        self._now = now
        self._save = save_checkpoint
        self._not_before = not_before
        self.overlap = _dt.timedelta(seconds=overlap_seconds)
        state = (load_checkpoint() if load_checkpoint else None) or {}
        self.last_key: dict[str, str] = dict(state.get("last_key") or {})
        self.processed: list[str] = list(state.get("processed") or [])[-self.MAX_PROCESSED_KEYS:]
        self._processed_set = set(self.processed)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def _today(self):
        import datetime as _dt

        return (self._now() if self._now else _dt.datetime.now(_dt.timezone.utc)).date()

    def _prefixes(self) -> list[str]:
        import datetime as _dt

        today = self._today()
        first = today - _dt.timedelta(days=1)
        # After downtime, catch up from the checkpoint's last day (bounded).
        for key in self.last_key.values():
            d = self._key_time(key)
            if d is not None and d.date() < first:
                first = max(d.date(), today - _dt.timedelta(days=self.MAX_CATCHUP_DAYS))
        days = [first + _dt.timedelta(days=i) for i in range((today - first).days + 1)]
        return [f"AWSLogs/{self.account}/CloudTrail/{r}/{d:%Y/%m/%d}/" for r in self.regions for d in days]

    @staticmethod
    def _key_time(key: str):
        """Delivery minute embedded in a CloudTrail log key (<acct>_CloudTrail_<region>_YYYYMMDDTHHmmZ_<id>.json.gz)."""
        import datetime as _dt
        import re

        m = re.search(r"_CloudTrail_[a-z0-9-]+_(\d{8}T\d{4})Z_", key.rsplit("/", 1)[-1])
        if not m:
            return None
        return _dt.datetime.strptime(m.group(1), "%Y%m%dT%H%M").replace(tzinfo=_dt.timezone.utc)

    def _start_after(self, prefix: str) -> str | None:
        last = self.last_key.get(prefix)
        if not last:
            return None
        t = self._key_time(last)
        if t is None:
            return last  # non-standard key name: plain lexicographic resume
        region = prefix.rstrip("/").split("/")[3]
        return f"{prefix}{self.account}_CloudTrail_{region}_{(t - self.overlap):%Y%m%dT%H%M}Z"

    def _historical(self, obj: dict) -> bool:
        if not self._not_before or obj.get("LastModified") is None:
            return False
        nb = self._not_before()
        return nb is not None and obj["LastModified"] < nb - self.overlap

    def _mark(self, prefix: str, key: str) -> None:
        if key not in self._processed_set:
            self.processed.append(key)
            self._processed_set.add(key)
            if len(self.processed) > self.MAX_PROCESSED_KEYS:
                drop = self.processed[: len(self.processed) - self.MAX_PROCESSED_KEYS]
                self.processed = self.processed[len(drop):]
                self._processed_set.difference_update(drop)
        if key > self.last_key.get(prefix, ""):
            self.last_key[prefix] = key

    def _checkpoint(self) -> None:
        if self._save:
            self._save({"last_key": dict(sorted(self.last_key.items())[-64:]), "processed": self.processed[-self.MAX_PROCESSED_KEYS:]})

    def poll_once(self) -> int:
        import gzip

        delivered = 0
        for prefix in self._prefixes():
            kwargs = {"Bucket": self.bucket, "Prefix": prefix}
            start_after = self._start_after(prefix)
            if start_after:
                kwargs["StartAfter"] = start_after
            while True:
                page = self.s3.list_objects_v2(**kwargs)
                for obj in page.get("Contents", []):
                    key = obj["Key"]
                    if key in self._processed_set:
                        continue  # overlap re-listing: already processed
                    if self._historical(obj):
                        self._mark(prefix, key)  # written before monitoring started: never downloaded
                        continue
                    body = self.s3.get_object(Bucket=self.bucket, Key=key)["Body"].read()
                    try:
                        data = json.loads(gzip.decompress(body) if key.endswith(".gz") else body)
                    except (OSError, ValueError):
                        log.warning("unreadable CloudTrail log file %s", key)
                        self._mark(prefix, key)
                        self._checkpoint()
                        continue
                    records = [r for r in data.get("Records", []) if r.get("eventSource") in self.GLOBAL_SOURCES]
                    if records:
                        self.handle_records(records)  # raises on temporary failure -> file (and later ones) retried next cycle
                        delivered += len(records)
                    self._mark(prefix, key)  # checkpoint advances only after successful processing
                    self._checkpoint()
                if not page.get("IsTruncated"):
                    break
                kwargs["ContinuationToken"] = page["NextContinuationToken"]
                kwargs.pop("StartAfter", None)
        return delivered

    def _run(self):
        while not self._stop.is_set():
            try:
                n = self.poll_once()
                self.status.update(cloudtrail_s3_connected=True, cloudtrail_s3_error=None)
                self.status["cloudtrail_s3_records"] = self.status.get("cloudtrail_s3_records", 0) + n
            except Exception as exc:  # noqa: BLE001 - keep the poller alive, report honestly
                log.warning("cloudtrail log poll failed: %s", type(exc).__name__)
                self.status.update(cloudtrail_s3_connected=False, cloudtrail_s3_error=f"{type(exc).__name__}: {exc}"[:300])
            if self.extra_tick:
                try:
                    self.extra_tick()
                except Exception as exc:  # noqa: BLE001
                    log.warning("drift check failed: %s", type(exc).__name__)
            self._stop.wait(self.interval)

    def start(self):
        self._thread = threading.Thread(target=self._run, name="aegistwin-cloudtrail-s3", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
