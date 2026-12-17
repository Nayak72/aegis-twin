"""Instrumented Firebase Spark evidence collector and monitoring-boundary reporter.

Replaces Pub/Sub / Cloud Logging polling with trusted backend and local Document Service
instrumentation storing verified cloud responses and local telemetry directly in SQLite.
Never fabricates Google Cloud Audit Logs.
"""
from __future__ import annotations

from datetime import datetime, timezone
import threading
from typing import Any

from ..config import Settings
from ..core.lab_model import LabMap, firebase_lab_map, utcnow

_QUEUE_LOCK = threading.Lock()
_PENDING_RECORDS: list[dict[str, Any]] = []


def record_telemetry_event(record: dict[str, Any]) -> None:
    """Queue a trusted backend or local Document Service telemetry record for SQLite ingestion."""
    with _QUEUE_LOCK:
        _PENDING_RECORDS.append(dict(record))


def drain_telemetry_records() -> list[dict[str, Any]]:
    with _QUEUE_LOCK:
        items = list(_PENDING_RECORDS)
        _PENDING_RECORDS.clear()
        return items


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
        records = drain_telemetry_records()
        self.last_poll_at = utcnow()
        if not records or self.ingest_fn is None:
            return 0
        try:
            inserted = int(self.ingest_fn(records, "firebase_instrumentation") or 0)
            self.last_error = None
            return inserted
        except Exception as exc:  # noqa: BLE001
            self.last_error = f"{type(exc).__name__}: {exc}"
            return 0


def monitoring_health(
    settings: Settings,
    *,
    last_poll_at: datetime | None = None,
    last_error: str | None = None,
) -> dict[str, Any]:
    """Return honest monitoring-boundary status for Firebase Spark (never masquerades as GCP Cloud Audit Logs)."""
    if settings.is_fixture:
        return {
            "status": "HEALTHY",
            "mode": "fixture",
            "source": "fixture_simulation",
            "pubsub_enabled": False,
            "cloud_audit_logs": False,
            "detail": "Offline fixture mode: evidence comes exclusively from local Firebase-oriented fixtures.",
            "monitoring_boundary": "Offline simulation only; no cloud requests are performed.",
            "last_poll_at": last_poll_at.isoformat() if last_poll_at else None,
        }

    return {
        "status": "HEALTHY" if not last_error else "DEGRADED",
        "mode": "firebase",
        "source": "firebase_cloud_response + local_document_service",
        "pubsub_enabled": False,
        "cloud_audit_logs": False,
        "detail": (
            f"Collecting actual Firebase Auth/Firestore HTTP responses, trusted backend admin deltas, "
            f"and locally hosted Document Service telemetry for project '{settings.firebase_project_id}'."
        ),
        "monitoring_boundary": (
            "Spark plan does not stream Cloud Audit Logs via Pub/Sub; visibility covers AegisTwin-executed "
            "Firebase requests, administrative operations, and local Document Service calls — not external third-party client traffic."
        ),
        "last_poll_at": last_poll_at.isoformat() if last_poll_at else datetime.now(timezone.utc).isoformat(),
        "last_error": last_error,
    }
