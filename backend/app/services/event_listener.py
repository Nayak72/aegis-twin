"""Starts and stops the GCP Pub/Sub event consumer and Cloud Logging API fallback poller."""
from __future__ import annotations

import json
import logging

from sqlalchemy import func, select

from ..core.lab_model import utcnow
from ..core.threat_intelligence import parse_time
from ..database import session_scope
from ..models import EventRow, MonitoringCheckpointRow, OperationRow
from . import incident_service as inc
from .runtime import Runtime

log = logging.getLogger("aegistwin.listener")
CHECKPOINT_KIND = "cloud_logging_poll_checkpoint"


def _since_start(rt: Runtime, records: list[dict]) -> list[dict]:
    if rt.monitor_not_before is None:
        return records
    kept = []
    for r in records:
        ts = r.get("timestamp") or r.get("receiveTimestamp")
        try:
            if ts and parse_time(ts) >= rt.monitor_not_before:
                kept.append(r)
            elif not ts:
                kept.append(r)
        except (KeyError, ValueError, TypeError):
            kept.append(r)
    rt.monitor["skipped_pre_start_history"] = rt.monitor.get("skipped_pre_start_history", 0) + len(records) - len(kept)
    return kept


def _init_not_before(rt: Runtime) -> None:
    with session_scope() as db:
        row = db.scalars(
            select(OperationRow)
            .where(
                OperationRow.environment_id == rt.settings.environment_id,
                OperationRow.kind == "monitor_start",
            )
            .order_by(OperationRow.id)
        ).first()
        if row is not None:
            rt.monitor_not_before = parse_time(json.loads(row.details_json)["not_before"])
            return
        cnt = db.scalar(select(func.count(EventRow.id)).where(EventRow.environment_id == rt.settings.environment_id))
        if not cnt:
            start = utcnow()
        else:
            start = db.scalar(
                select(func.min(EventRow.received_at)).where(
                    EventRow.environment_id == rt.settings.environment_id,
                    EventRow.data_source.in_(["live", "drift"]),
                )
            )
            if start is None:
                rt.monitor_not_before = None
                return
            start = parse_time(start)
        inc.record_operation(db, "monitor_start", "live-gcp-monitoring", {"not_before": start.isoformat()}, status="RECORDED")
    rt.monitor_not_before = start


def start_listener(rt: Runtime) -> bool:
    if rt.settings.is_fixture or not rt.settings.event_poll_enabled:
        return False
    _init_not_before(rt)
    _start_logging_poller(rt)
    if not rt.settings.pubsub_subscription or rt.consumer is not None:
        return False

    from ..adapters.gcp_events import PubSubEventConsumer

    def handle(records):
        return inc.ingest_records(rt, _since_start(rt, records), "live")

    def failure(message_id: str, reason: str):
        with session_scope() as db:
            inc.record_operation(db, "event_failure", message_id, {"reason": reason}, status="RECORDED")

    rt.consumer = PubSubEventConsumer(
        subscriber_client=rt.adapter.subscriber_client(),
        subscription_path=rt.adapter.subscription_path(),
        project_id=rt.settings.gcp_project_id,
        on_records=handle,
        on_failure=failure,
        monitor_state=rt.monitor,
    )
    started = rt.consumer.start()
    log.info("Pub/Sub pull consumer started=%s subscription=%s", started, rt.settings.pubsub_subscription)
    return started


def _start_logging_poller(rt: Runtime) -> None:
    if getattr(rt, "log_poller", None) is not None:
        return
    from ..adapters.gcp_events import CloudLoggingPoller
    from .drift import check_drift

    env_id = rt.settings.environment_id
    ckpt_key = rt.settings.gcp_project_id or "default"

    def handle(records):
        return inc.ingest_records(rt, _since_start(rt, records), "live")

    def load():
        return load_poller_checkpoint(env_id, ckpt_key)

    def save(state):
        save_poller_checkpoint(env_id, ckpt_key, state)

    rt.log_poller = CloudLoggingPoller(
        logging_client=rt.adapter.logging_client(),
        project_id=rt.settings.gcp_project_id,
        on_records=handle,
        monitor_state=rt.monitor,
        poll_seconds=rt.settings.audit_log_poll_seconds,
        extra_tick=(lambda: check_drift(rt)) if rt.settings.drift_check_enabled else None,
        load_checkpoint=load,
        save_checkpoint=save,
        not_before=lambda: rt.monitor_not_before,
    )
    rt.log_poller.start()
    log.info("Cloud Logging fallback poller started for project %s", rt.settings.gcp_project_id)


def load_poller_checkpoint(env_id: str, key: str) -> dict | None:
    with session_scope() as db:
        row = db.scalars(
            select(MonitoringCheckpointRow).where(
                MonitoringCheckpointRow.environment_id == env_id,
                MonitoringCheckpointRow.source == CHECKPOINT_KIND,
                MonitoringCheckpointRow.checkpoint_key == key,
            )
        ).first()
        return json.loads(row.cursor) if (row and row.cursor) else None


def save_poller_checkpoint(env_id: str, key: str, state: dict) -> None:
    with session_scope() as db:
        row = db.scalars(
            select(MonitoringCheckpointRow).where(
                MonitoringCheckpointRow.environment_id == env_id,
                MonitoringCheckpointRow.source == CHECKPOINT_KIND,
                MonitoringCheckpointRow.checkpoint_key == key,
            )
        ).first()
        serialized = json.dumps(state, default=str)
        if row is None:
            db.add(MonitoringCheckpointRow(environment_id=env_id, source=CHECKPOINT_KIND, checkpoint_key=key, cursor=serialized))
        else:
            row.cursor = serialized
            row.updated_at = utcnow()


def stop_listener(rt: Runtime) -> None:
    if getattr(rt, "log_poller", None) is not None:
        rt.log_poller.stop()
        rt.log_poller = None
    if rt.consumer is not None:
        rt.consumer.stop()
        rt.consumer = None
