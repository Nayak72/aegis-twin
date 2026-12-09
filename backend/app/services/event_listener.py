"""Starts/stops the single SQS consumer in AWS mode."""
from __future__ import annotations

import logging

from ..database import session_scope
from . import incident_service as inc
from .runtime import Runtime

log = logging.getLogger("aegistwin.listener")


def _since_start(rt: Runtime, records: list[dict]) -> list[dict]:
    """A fresh database starts monitoring from 'now': backlog and log history from before its first start are skipped."""
    if rt.monitor_not_before is None:
        return records
    from ..core.threat_intelligence import parse_time

    kept = []
    for r in records:
        try:
            if parse_time(r["eventTime"]) >= rt.monitor_not_before:
                kept.append(r)
        except (KeyError, ValueError):
            kept.append(r)  # let normal validation handle malformed records
    rt.monitor["skipped_pre_start_history"] = rt.monitor.get("skipped_pre_start_history", 0) + len(records) - len(kept)
    return kept


def _init_not_before(rt: Runtime) -> None:
    """Live monitoring covers activity from this database's FIRST start onwards - across restarts too.

    The cutoff used to apply only to an empty database. After a restart it was dropped, so the CloudTrail S3 log
    poller re-read the trail's history and turned old policy changes (from earlier sessions, whose operator context
    this database never recorded) into new 'Suspicious activity' incidents. The start time is now stored once and
    reused; databases created before this fix fall back to when they first received a live event.
    """
    import json

    from sqlalchemy import func, select

    from ..core.lab_model import utcnow
    from ..core.threat_intelligence import parse_time
    from ..models import EventRow, OperationRow

    with session_scope() as db:
        row = db.scalars(select(OperationRow).where(OperationRow.kind == "monitor_start").order_by(OperationRow.id)).first()
        if row is not None:
            rt.monitor_not_before = parse_time(json.loads(row.details_json)["not_before"])
            return
        if not db.scalar(select(func.count(EventRow.id))):
            start = utcnow()
        else:  # pre-existing database: when it first RECEIVED a live event marks when monitoring began
            start = db.scalar(select(func.min(EventRow.received_at)).where(EventRow.data_source.in_(["live", "drift"])))
            if start is None:
                rt.monitor_not_before = None
                return
            start = parse_time(start)
        inc.record_operation(db, "monitor_start", "live-monitoring", {"not_before": start.isoformat()}, status="RECORDED")
    rt.monitor_not_before = start


def start_listener(rt: Runtime) -> bool:
    if rt.settings.is_fixture or not rt.settings.event_poll_enabled:
        return False
    _init_not_before(rt)
    _start_log_poller(rt)
    if not rt.settings.sqs_queue_url:
        return False
    if rt.consumer is not None:
        return False
    from ..adapters.aws_events import SqsConsumer

    def handle(records):
        inc.ingest_records(rt, _since_start(rt, records), "live")

    def failure(message_id: str, reason: str):
        with session_scope() as db:
            inc.record_operation(db, "event_failure", message_id, {"reason": reason}, status="RECORDED")

    from ..adapters.aws_remediation import client_config

    sqs = rt.adapter.session.client("sqs", config=client_config(read_timeout=40))  # > the 20 s long-poll wait
    rt.consumer = SqsConsumer(sqs, rt.settings.sqs_queue_url, rt.settings.allowed_account_id,
                              handle, failure, rt.monitor)
    started = rt.consumer.start()
    log.info("SQS consumer started=%s", started)
    return started


def _start_log_poller(rt: Runtime) -> None:
    """Global IAM events from the trail's S3 log files + periodic configuration-drift check (AWS mode)."""
    bucket = rt.settings.aws_names.get("aegis-cloudtrail-logs")
    if not bucket or getattr(rt, "log_poller", None) is not None:
        return
    from ..adapters.aws_events import CloudTrailLogPoller
    from .drift import check_drift

    def handle(records):
        inc.ingest_records(rt, _since_start(rt, records), "live")

    from ..adapters.aws_remediation import client_config

    def load():
        return load_poller_checkpoint(bucket)

    def save(state):
        save_poller_checkpoint(bucket, state)

    rt.log_poller = CloudTrailLogPoller(rt.adapter.session.client("s3", config=client_config()), bucket, rt.settings.allowed_account_id,
                                        rt.settings.cloudtrail_global_regions, handle, rt.monitor,
                                        rt.settings.cloudtrail_log_poll_seconds,
                                        extra_tick=(lambda: check_drift(rt)) if rt.settings.drift_check_enabled else None,
                                        load_checkpoint=load, save_checkpoint=save, not_before=lambda: rt.monitor_not_before)
    rt.log_poller.start()
    log.info("CloudTrail S3 log poller started for %s", rt.settings.cloudtrail_global_regions)


CHECKPOINT_KIND = "cloudtrail_s3_checkpoint"


def load_poller_checkpoint(bucket: str) -> dict | None:
    """The S3 poller checkpoint is stored in this database (one row per trail bucket), so it is restart-safe and a fresh
    database starts fresh."""
    import json

    from sqlalchemy import select

    from ..models import OperationRow

    with session_scope() as db:
        row = db.scalars(select(OperationRow).where(OperationRow.kind == CHECKPOINT_KIND, OperationRow.reference == bucket)
                         .order_by(OperationRow.id.desc())).first()
        return json.loads(row.details_json) if row else None


def save_poller_checkpoint(bucket: str, state: dict) -> None:
    import json

    from sqlalchemy import select

    from ..models import OperationRow

    with session_scope() as db:
        row = db.scalars(select(OperationRow).where(OperationRow.kind == CHECKPOINT_KIND, OperationRow.reference == bucket)
                         .order_by(OperationRow.id.desc())).first()
        if row is None:
            inc.record_operation(db, CHECKPOINT_KIND, bucket, state, status="RECORDED")
        else:
            row.details_json = json.dumps(state, default=str)


def stop_listener(rt: Runtime) -> None:
    if getattr(rt, "log_poller", None) is not None:
        rt.log_poller.stop()
        rt.log_poller = None
    if rt.consumer is not None:
        rt.consumer.stop()
        rt.consumer = None
