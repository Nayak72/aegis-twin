"""Instrumented Firebase Spark evidence collector and monitoring-boundary reporter.

Replaces Pub/Sub / Cloud Logging polling with trusted backend and local Document Service
instrumentation storing verified cloud responses and local telemetry directly in SQLite.
Uses a transactional SQLite inbox (`TelemetryInboxRow`) so events are never discarded before
ingestion succeeds. Never fabricates Google Cloud Audit Logs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import threading
from typing import Any
import uuid

from sqlalchemy import func, select

from ..config import Settings, get_settings
from ..core.lab_model import LabMap, firebase_lab_map, utcnow
from ..database import get_engine, session_scope
from ..models import TelemetryInboxRow

_QUEUE_LOCK = threading.Lock()
_CONSUME_LOCK = threading.Lock()
_PREINIT_BUFFER: list[tuple[str, str, dict[str, Any]]] = []


def _stable_event_id(record: dict[str, Any]) -> str:
    existing = str(record.get("event_id") or "").strip()
    if existing:
        return existing[:128]
    basis = "|".join(
        [
            str(record.get("project_id") or ""),
            str(record.get("operation") or record.get("event_name") or ""),
            str(record.get("actor_uid") or record.get("actor_identity") or ""),
            str(record.get("document_id") or ""),
            str(record.get("correlation_id") or ""),
            str(record.get("request_timestamp") or ""),
            str(record.get("http_status") or ""),
            str(record.get("evidence_source") or ""),
        ]
    )
    digest = hashlib.sha256(basis.encode("utf-8")).hexdigest()[:20]
    return f"fb-{digest}-{uuid.uuid4().hex[:8]}"


def _persist_inbox_entry(env_id: str, event_id: str, payload: dict[str, Any]) -> None:
    with session_scope() as db:
        exists = db.scalar(
            select(TelemetryInboxRow.id).where(
                TelemetryInboxRow.environment_id == env_id,
                TelemetryInboxRow.event_id == event_id,
            )
        )
        if exists is not None:
            return
        db.add(
            TelemetryInboxRow(
                environment_id=env_id,
                event_id=event_id,
                payload_json=json.dumps(payload, default=str),
                status="PENDING",
                attempts=0,
            )
        )


def record_telemetry_event(record: dict[str, Any]) -> str:
    """Durably persist a trusted Firebase or Document Service telemetry record to the SQLite inbox."""
    payload = dict(record)
    env_id = str(payload.get("environment_id") or "").strip()
    if not env_id:
        pid = str(payload.get("project_id") or "").strip()
        if pid and pid != "aegistwin-fixture-lab":
            env_id = f"firebase:{pid}"
        else:
            try:
                env_id = get_settings().environment_id
            except Exception:  # noqa: BLE001
                env_id = "fixture:local"
        payload["environment_id"] = env_id
    event_id = _stable_event_id(payload)
    payload["event_id"] = event_id

    if get_engine() is None:
        with _QUEUE_LOCK:
            _PREINIT_BUFFER.append((env_id, event_id, payload))
        return event_id

    _persist_inbox_entry(env_id, event_id, payload)
    return event_id


def _flush_preinit_buffer() -> None:
    if get_engine() is None:
        return
    with _QUEUE_LOCK:
        pending = list(_PREINIT_BUFFER)
        _PREINIT_BUFFER.clear()
    for index, (env_id, event_id, payload) in enumerate(pending):
        try:
            _persist_inbox_entry(env_id, event_id, payload)
        except Exception:  # noqa: BLE001
            with _QUEUE_LOCK:
                _PREINIT_BUFFER[0:0] = pending[index:]
            raise


class FirebaseEvidenceCollector:
    """Drains queued Firebase cloud request outcomes, admin mutations, and local Document Service logs into SQLite."""

    def __init__(
        self,
        settings: Settings,
        *,
        lab: LabMap | None = None,
        ingest_fn=None,
    ) -> None:
        self.settings = settings
        self.lab = lab or firebase_lab_map(settings)
        self.ingest_fn = ingest_fn
        self._running = False
        self.last_poll_at: datetime | None = None
        self.last_error: str | None = None

    def start(self) -> bool:
        self._running = True
        return True

    def stop(self) -> None:
        self._running = False

    def poll_once(self) -> int:
        self.last_poll_at = utcnow()
        if self.ingest_fn is None or get_engine() is None:
            return 0
        with _CONSUME_LOCK:
            _flush_preinit_buffer()
            env_id = self.settings.environment_id
            with session_scope() as db:
                rows = db.scalars(
                    select(TelemetryInboxRow)
                    .where(
                        TelemetryInboxRow.environment_id == env_id,
                        TelemetryInboxRow.status.in_(("PENDING", "FAILED")),
                    )
                    .order_by(TelemetryInboxRow.id)
                    .limit(200)
                ).all()
                batch_ids = []
                records = []
                for r in rows:
                    try:
                        payload = json.loads(r.payload_json)
                        from ..core.threat_intelligence import in_scope, normalize
                        normalized = normalize(payload, self.lab, utcnow(), "live")
                        if not in_scope(normalized, self.lab):
                            r.status = "REJECTED_OUT_OF_SCOPE"
                            r.last_error = "Telemetry is outside the configured laboratory scope"
                            continue
                        records.append(payload)
                        batch_ids.append(r.id)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        r.status = "QUARANTINED"
                        r.attempts = int(r.attempts or 0) + 1
                        r.last_error = "Malformed telemetry in inbox"
            if not records:
                self.last_error = None
                return 0
            try:
                inserted = int(self.ingest_fn(records, "firebase_instrumentation") or 0)
            except Exception as exc:  # noqa: BLE001
                err_msg = f"{type(exc).__name__}: {exc}"
                self.last_error = err_msg
                with session_scope() as db:
                    for rid in batch_ids:
                        row = db.get(TelemetryInboxRow, rid)
                        if row is not None and row.status != "PROCESSED":
                            row.status = "FAILED"
                            row.attempts = int(row.attempts or 0) + 1
                            row.last_error = err_msg[:500]
                return 0

            done_at = utcnow()
            with session_scope() as db:
                for rid in batch_ids:
                    row = db.get(TelemetryInboxRow, rid)
                    if row is not None:
                        row.status = "PROCESSED"
                        row.last_error = None
                        row.processed_at = done_at
            self.last_error = None
            return inserted


def _inbox_counts(env_id: str) -> tuple[int, int]:
    if get_engine() is None:
        with _QUEUE_LOCK:
            return len(_PREINIT_BUFFER), 0
    try:
        with session_scope() as db:
            pending = int(
                db.scalar(
                    select(func.count(TelemetryInboxRow.id)).where(
                        TelemetryInboxRow.environment_id == env_id,
                        TelemetryInboxRow.status == "PENDING",
                    )
                )
                or 0
            )
            failed = int(
                db.scalar(
                    select(func.count(TelemetryInboxRow.id)).where(
                        TelemetryInboxRow.environment_id == env_id,
                        TelemetryInboxRow.status.in_(("FAILED", "QUARANTINED")),
                    )
                )
                or 0
            )
            return pending, failed
    except Exception:  # noqa: BLE001
        return 0, 1


def monitoring_health(
    settings: Settings,
    *,
    last_poll_at: datetime | None = None,
    last_error: str | None = None,
) -> dict[str, Any]:
    """Return honest monitoring-boundary status for Firebase Spark (never masquerades as GCP Cloud Audit Logs)."""
    pending_cnt, failed_cnt = _inbox_counts(settings.environment_id)
    if settings.is_fixture:
        return {
            "status": "HEALTHY",
            "mode": "fixture",
            "source": "fixture_simulation",
            "pubsub_enabled": False,
            "cloud_audit_logs": False,
            "pending_events": pending_cnt,
            "failed_events": failed_cnt,
            "detail": "Offline fixture mode: evidence comes exclusively from local Firebase-oriented fixtures.",
            "monitoring_boundary": "Offline simulation only; no cloud requests are performed.",
            "last_poll_at": last_poll_at.isoformat() if last_poll_at else None,
            "last_error": last_error,
        }

    from ..core.lab_model import as_utc
    stale = last_poll_at is None or (utcnow() - as_utc(last_poll_at)).total_seconds() > 60
    status = "DEGRADED" if (last_error or failed_cnt > 0 or stale) else "HEALTHY"
    return {
        "status": status,
        "mode": "firebase",
        "source": "firebase_cloud_response + local_document_service",
        "pubsub_enabled": False,
        "cloud_audit_logs": False,
        "pending_events": pending_cnt,
        "failed_events": failed_cnt,
        "detail": (
            f"Collecting actual Firebase Auth/Firestore HTTP responses, trusted backend admin deltas, "
            f"and locally hosted Document Service telemetry for project '{settings.firebase_project_id}' "
            f"(inbox pending={pending_cnt}, failed={failed_cnt})."
        ),
        "monitoring_boundary": (
            "Spark plan does not stream Cloud Audit Logs via Pub/Sub; visibility covers AegisTwin-executed "
            "Firebase requests, administrative operations, and local Document Service calls — not external third-party client traffic."
        ),
        "last_poll_at": last_poll_at.isoformat() if last_poll_at else None,
        "last_error": last_error,
    }
