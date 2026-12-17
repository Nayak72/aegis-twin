"""GCP Cloud Logging -> Logging Sink -> Pub/Sub pull ingestion & Cloud Logging API fallback poller."""
from __future__ import annotations

import base64
import json
import logging
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from ..config import Settings

log = logging.getLogger("aegistwin.gcp.events")


def _extract_project_from_entry(entry: dict[str, Any]) -> str | None:
    labels = (entry.get("resource") or {}).get("labels") or {}
    if labels.get("project_id"):
        return str(labels["project_id"])
    log_name = str(entry.get("logName") or "")
    parts = log_name.split("/")
    if len(parts) >= 2 and parts[0] == "projects":
        return parts[1]
    return None


def decode_pubsub_payload(raw_bytes: bytes) -> dict[str, Any]:
    """Decode raw SDK bytes ONCE (handling optional push-style JSON envelope without double-decoding)."""
    text = raw_bytes.decode("utf-8")
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("Pub/Sub message payload must be a JSON object")
    if "logName" in obj or "protoPayload" in obj or "jsonPayload" in obj:
        return obj
    msg = obj.get("message")
    if isinstance(msg, dict) and isinstance(msg.get("data"), str):
        inner = base64.b64decode(msg["data"]).decode("utf-8")
        decoded = json.loads(inner)
        if not isinstance(decoded, dict):
            raise ValueError("Decoded Pub/Sub envelope data must be a JSON object")
        return decoded
    raise ValueError("Unrecognized Pub/Sub LogEntry payload shape")


class PubSubEventConsumer:
    """Pulls Cloud Audit & Cloud Run LogEntries from Pub/Sub, ingests durably BEFORE ack."""

    def __init__(
        self,
        *,
        subscriber_client,
        subscription_path: str,
        project_id: str,
        on_records: Callable[[list[dict[str, Any]]], dict],
        on_failure: Callable[[str, str], None],
        monitor_state: dict[str, Any],
        max_messages: int = 25,
        pull_interval_seconds: float = 2.0,
    ):
        self.subscriber = subscriber_client
        self.subscription_path = subscription_path
        self.project_id = project_id
        self.on_records = on_records
        self.on_failure = on_failure
        self.monitor = monitor_state
        self.max_messages = max_messages
        self.pull_interval_seconds = pull_interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if self.subscriber is None or not self.subscription_path:
            self.monitor["connected"] = False
            self.monitor["last_error"] = "Pub/Sub subscription or client is not configured."
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aegistwin-pubsub-consumer", daemon=True)
        self._thread.start()
        self.monitor["connected"] = True
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None
        self.monitor["connected"] = False

    def poll_once(self) -> int:
        """Execute one bounded synchronous pull cycle and return ack count."""
        resp = self.subscriber.pull(
            request={"subscription": self.subscription_path, "max_messages": self.max_messages},
            timeout=10.0,
        )
        received = list(getattr(resp, "received_messages", None) or [])
        if not received:
            self.monitor["connected"] = True
            return 0
        self.monitor["messages_received"] = self.monitor.get("messages_received", 0) + len(received)

        valid_entries: list[tuple[str, dict[str, Any]]] = []
        malformed_acks: list[str] = []
        for rm in received:
            ack_id = rm.ack_id
            msg = rm.message
            msg_id = str(getattr(msg, "message_id", ack_id))
            try:
                entry = decode_pubsub_payload(bytes(msg.data))
                entry_project = _extract_project_from_entry(entry)
                if entry_project and self.project_id and entry_project != self.project_id:
                    self.on_failure(msg_id, f"cross_project_ignored:{entry_project}")
                    malformed_acks.append(ack_id)
                    continue
                valid_entries.append((ack_id, entry))
            except Exception as exc:  # noqa: BLE001
                self.on_failure(msg_id, f"malformed:{type(exc).__name__}")
                malformed_acks.append(ack_id)

        ack_ids = list(malformed_acks)
        if valid_entries:
            records = [e for _, e in valid_entries]
            self.on_records(records)  # Durable DB commit happens inside on_records BEFORE ack!
            ack_ids.extend(aid for aid, _ in valid_entries)

        if ack_ids:
            self.subscriber.acknowledge(request={"subscription": self.subscription_path, "ack_ids": ack_ids}, timeout=10.0)
        self.monitor["connected"] = True
        self.monitor["last_error"] = None
        return len(ack_ids)

    def _run(self) -> None:
        backoff = self.pull_interval_seconds
        while not self._stop.is_set():
            try:
                self.poll_once()
                backoff = self.pull_interval_seconds
            except Exception as exc:  # noqa: BLE001
                self.monitor["connected"] = False
                self.monitor["last_error"] = f"Pub/Sub pull failed: {type(exc).__name__}"
                log.warning("Pub/Sub pull error: %s", type(exc).__name__)
                backoff = min(30.0, backoff * 1.5)
            self._stop.wait(backoff)


class CloudLoggingPoller:
    """Bounded Cloud Logging API fallback poller using persistent checkpoints with overlap window."""

    def __init__(
        self,
        *,
        logging_client,
        project_id: str,
        on_records: Callable[[list[dict[str, Any]]], dict],
        monitor_state: dict[str, Any],
        poll_seconds: int = 10,
        extra_tick: Callable[[], Any] | None = None,
        load_checkpoint: Callable[[], dict | None] | None = None,
        save_checkpoint: Callable[[dict], None] | None = None,
        not_before: Callable[[], datetime | None] | None = None,
    ):
        self.logging_client = logging_client
        self.project_id = project_id
        self.on_records = on_records
        self.monitor = monitor_state
        self.poll_seconds = max(3, int(poll_seconds))
        self.extra_tick = extra_tick
        self.load_checkpoint = load_checkpoint
        self.save_checkpoint = save_checkpoint
        self.not_before = not_before
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if self.logging_client is None or not self.project_id:
            return False
        if self._thread is not None and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aegistwin-cloud-logging-poller", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def poll_once(self) -> int:
        if self.logging_client is None or not self.project_id:
            return 0
        ckpt = (self.load_checkpoint() if self.load_checkpoint else None) or {}
        # Keep the query fixed while paging. Advancing a timestamp after the first
        # page can silently discard the rest of a burst, including entries with
        # identical timestamps. Persist the token only after durable ingestion.
        page_token = ckpt.get("page_token")
        if page_token and ckpt.get("window_start") and ckpt.get("window_end"):
            floor_dt = datetime.fromisoformat(ckpt["window_start"])
            end_dt = datetime.fromisoformat(ckpt["window_end"])
        else:
            end_dt = datetime.now(timezone.utc)
            floor_dt = end_dt - timedelta(minutes=10)
            if ckpt.get("last_timestamp"):
                try:
                    parsed = datetime.fromisoformat(str(ckpt["last_timestamp"]).replace("Z", "+00:00"))
                    floor_dt = parsed - timedelta(seconds=60)
                except ValueError:
                    pass
            if self.not_before:
                nb = self.not_before()
                if nb is not None:
                    floor_dt = max(floor_dt, nb)
            page_token = None

        filter_expr = (
            f'timestamp >= "{floor_dt.astimezone(timezone.utc).isoformat()}" AND '
            f'timestamp < "{end_dt.astimezone(timezone.utc).isoformat()}" AND '
            '(logName:"cloudaudit.googleapis.com" OR resource.type="cloud_run_revision")'
        )
        entries = []
        iterator = self.logging_client.list_entries(
            resource_names=[f"projects/{self.project_id}"],
            filter_=filter_expr,
            order_by="timestamp asc",
            page_size=50,
            max_results=50,
            page_token=page_token,
        )
        for entry in iterator:
            api_repr = entry.to_api_repr() if hasattr(entry, "to_api_repr") else dict(entry)
            entries.append(api_repr)

        if entries:
            self.on_records(entries)
        if self.save_checkpoint:
            next_token = iterator.next_page_token
            checkpoint = {"updated_at": datetime.now(timezone.utc).isoformat()}
            if next_token:
                checkpoint.update(page_token=next_token, window_start=floor_dt.isoformat(), window_end=end_dt.isoformat())
            else:
                checkpoint["last_timestamp"] = end_dt.isoformat()
            self.save_checkpoint(checkpoint)
        if self.extra_tick:
            try:
                self.extra_tick()
            except Exception as exc:  # noqa: BLE001
                log.warning("drift check tick error: %s", type(exc).__name__)
        return len(entries)

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as exc:  # noqa: BLE001
                self.monitor["last_error"] = f"Cloud Logging poll failed: {type(exc).__name__}"
                log.warning("Cloud Logging poll error: %s", type(exc).__name__)
            self._stop.wait(self.poll_seconds)


def monitoring_health(
    settings: Settings,
    *,
    creds=None,
    logging_client=None,
    subscriber_client=None,
    subscription_path: str = "",
    detailed: bool = False,
) -> dict[str, Any]:
    """Read-only verification of Cloud Audit Logs, Cloud Logging Sink, and Pub/Sub subscription."""
    checks: dict[str, Any] = {
        "mode": "gcp",
        "project_id": settings.gcp_project_id,
        "logging_sink": settings.logging_sink,
        "pubsub_topic": settings.pubsub_topic,
        "pubsub_subscription": settings.pubsub_subscription,
    }
    try:
        from google.cloud import logging_v2, pubsub_v1

        lc = logging_client or logging_v2.Client(project=settings.gcp_project_id, credentials=creds)
        sub = subscriber_client or pubsub_v1.SubscriberClient(credentials=creds)

        sink_ok = False
        sink_writer = None
        sink_detail = "Sink not found or unreadable"
        if settings.logging_sink:
            try:
                sink_obj = lc.sink(settings.logging_sink)
                sink_obj.reload()
                sink_ok = True
                sink_writer = getattr(sink_obj, "writer_identity", None)
                sink_detail = f"Sink destination={getattr(sink_obj, 'destination', '')}"
            except Exception as exc:  # noqa: BLE001
                sink_detail = f"{type(exc).__name__}: {str(exc)[:140]}"

        sub_ok = False
        sub_detail = "Subscription unreadable"
        if subscription_path:
            try:
                sub_obj = sub.get_subscription(request={"subscription": subscription_path}, timeout=8.0)
                sub_ok = True
                sub_detail = f"Subscription topic={getattr(sub_obj, 'topic', '')}"
            except Exception as exc:  # noqa: BLE001
                sub_detail = f"{type(exc).__name__}: {str(exc)[:140]}"

        healthy = sink_ok and sub_ok
        checks.update(
            {
                "status": "HEALTHY" if healthy else "DEGRADED",
                "sink_configured": sink_ok,
                "sink_writer_identity": sink_writer,
                "sink_detail": sink_detail,
                "subscription_ready": sub_ok,
                "subscription_detail": sub_detail,
            }
        )
        if detailed:
            checks["data_access_services_required"] = [
                "iam.googleapis.com",
                "iamcredentials.googleapis.com",
                "storage.googleapis.com",
                "firestore.googleapis.com",
                "run.googleapis.com",
            ]
        return checks
    except Exception as exc:  # noqa: BLE001
        checks.update({"status": "ERROR", "detail": f"{type(exc).__name__}: {str(exc)[:180]}"})
        return checks
