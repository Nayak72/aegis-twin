"""Starts/stops the single SQS consumer in AWS mode."""
from __future__ import annotations

import logging

from ..database import session_scope
from . import incident_service as inc
from .runtime import Runtime

log = logging.getLogger("aegistwin.listener")


def start_listener(rt: Runtime) -> bool:
    if rt.settings.is_fixture or not rt.settings.event_poll_enabled:
        return False
    _start_log_poller(rt)
    if not rt.settings.sqs_queue_url:
        return False
    if rt.consumer is not None:
        return False
    from ..adapters.aws_events import SqsConsumer

    def handle(records):
        inc.ingest_records(rt, records, "live")

    def failure(message_id: str, reason: str):
        with session_scope() as db:
            inc.record_operation(db, "event_failure", message_id, {"reason": reason}, status="RECORDED")

    rt.consumer = SqsConsumer(rt.adapter.session.client("sqs"), rt.settings.sqs_queue_url, rt.settings.allowed_account_id,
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
        inc.ingest_records(rt, records, "live")

    rt.log_poller = CloudTrailLogPoller(rt.adapter.session.client("s3"), bucket, rt.settings.allowed_account_id,
                                        rt.settings.cloudtrail_global_regions, handle, rt.monitor,
                                        rt.settings.cloudtrail_log_poll_seconds,
                                        extra_tick=(lambda: check_drift(rt)) if rt.settings.drift_check_enabled else None)
    rt.log_poller.start()
    log.info("CloudTrail S3 log poller started for %s", rt.settings.cloudtrail_global_regions)


def stop_listener(rt: Runtime) -> None:
    if getattr(rt, "log_poller", None) is not None:
        rt.log_poller.stop()
        rt.log_poller = None
    if rt.consumer is not None:
        rt.consumer.stop()
        rt.consumer = None
