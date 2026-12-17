"""Starts, polls, and drains trusted Firebase Spark + local Document Service evidence into SQLite."""
from __future__ import annotations

import json
import logging
import threading
import time

from sqlalchemy import func, select

from ..adapters.firebase_evidence import FirebaseEvidenceCollector
from ..core.lab_model import utcnow
from ..core.threat_intelligence import parse_time
from ..database import session_scope
from ..models import EventRow, OperationRow
from . import incident_service as inc
from .runtime import Runtime

log = logging.getLogger("aegistwin.listener")


def _since_start(rt: Runtime, records: list[dict]) -> list[dict]:
    if rt.monitor_not_before is None:
        return records
    kept = []
    for r in records:
        ts = r.get("request_timestamp") or r.get("timestamp") or r.get("event_time")
        try:
            if ts and parse_time(ts) >= rt.monitor_not_before:
                kept.append(r)
            elif not ts:
                kept.append(r)
        except (KeyError, ValueError, TypeError):
            kept.append(r)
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
        inc.record_operation(db, "monitor_start", "firebase-spark-instrumentation", {"not_before": start.isoformat()}, status="RECORDED")
    rt.monitor_not_before = start


class _CollectorLoop:
    def __init__(self, collector: FirebaseEvidenceCollector, interval_seconds: float = 1.0):
        self.collector = collector
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        if self._thread is not None and self._thread.is_alive():
            return True
        self.collector.start()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="aegistwin-firebase-telemetry", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        self.collector.stop()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)

    def poll_once(self) -> int:
        return self.collector.poll_once()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.collector.poll_once()
            except Exception as exc:  # noqa: BLE001
                self.collector.last_error = f"{type(exc).__name__}: telemetry collector failed"
                log.warning("Firebase telemetry drain error: %s", exc)
            self._stop.wait(self.interval_seconds)


def start_listener(rt: Runtime) -> bool:
    if rt.settings.is_fixture:
        return False
    _init_not_before(rt)
    if rt.consumer is not None:
        return True

    def handle(records, _source=None):
        if not records:
            return 0
        # Durable inbox entries may predate this process (or the first listener start).
        # Never discard them based on a process-local monitoring start timestamp.
        res = inc.ingest_records(rt, records, "live")
        rt.monitor["events_ingested"] = int(rt.monitor.get("events_ingested", 0)) + int(res.get("stored", 0))
        rt.monitor["last_received_at"] = utcnow().isoformat()
        return int(res.get("stored", 0))

    collector = FirebaseEvidenceCollector(rt.settings, lab=rt.lab, ingest_fn=handle)
    loop = _CollectorLoop(collector, interval_seconds=1.0)
    started = loop.start()
    rt.consumer = loop
    rt.log_poller = collector
    rt.monitor["connected"] = started
    log.info("Firebase telemetry collector started=%s project=%s", started, rt.settings.firebase_project_id)
    return started


def poll_now(rt: Runtime) -> dict:
    collected = 0
    if rt.consumer is not None:
        collected += int(rt.consumer.poll_once() or 0)
    if rt.settings.drift_check_enabled and not rt.settings.is_fixture:
        from .drift import check_drift

        d = check_drift(rt)
    else:
        d = {"drift_findings": 0}
    return {"telemetry_ingested": collected, "drift": d, "monitor": dict(rt.monitor)}


def stop_listener(rt: Runtime) -> None:
    if rt.consumer is not None:
        rt.consumer.stop()
        rt.consumer = None
    rt.log_poller = None
