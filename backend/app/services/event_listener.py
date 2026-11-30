"""Starts/stops the single SQS consumer in AWS mode."""
from __future__ import annotations

import logging

from ..database import session_scope
from . import incident_service as inc
from .runtime import Runtime

log = logging.getLogger("aegistwin.listener")


def start_listener(rt: Runtime) -> bool:
    if rt.settings.is_fixture or not rt.settings.event_poll_enabled or not rt.settings.sqs_queue_url:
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


def stop_listener(rt: Runtime) -> None:
    if rt.consumer is not None:
        rt.consumer.stop()
        rt.consumer = None
