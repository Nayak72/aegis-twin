"""Persist model-only AWS rehearsals without changing the active lab or runtime cache."""
from __future__ import annotations

import json
import uuid
from html import escape

from sqlalchemy import select

from ..core.safety import SafetyError, validate_account
from ..database import session_scope
from ..errors import ServiceError, conflict, not_found
from ..models import ScenarioRehearsalRow
from .lab_reset import known_sessions
from .rehearsal_engine import evaluate


def get(rehearsal_id):
    with session_scope() as db:
        row = db.get(ScenarioRehearsalRow, rehearsal_id)
        if row is None:
            raise not_found("rehearsal")
        return json.loads(row.result_json)


def history(scenario_id):
    with session_scope() as db:
        rows = db.scalars(select(ScenarioRehearsalRow).where(ScenarioRehearsalRow.scenario_id == scenario_id)
                          .order_by(ScenarioRehearsalRow.created_at.desc())).all()
        return [{"rehearsal_id": row.id, "scenario_id": row.scenario_id, "created_at": row.created_at.isoformat(),
                 "mode": "aws_rehearsal"} for row in rows]


def render_html(result):
    """Self-contained export; the complete stored payload remains explicitly labelled as simulated."""
    name = escape(result["scenario_id"])
    run_id = escape(result["rehearsal_id"])
    payload = escape(json.dumps(result, indent=2, ensure_ascii=False))
    return ("<!doctype html><html><head><meta charset='utf-8'><title>Simulated AWS rehearsal</title>"
            "<style>body{font:15px system-ui;max-width:1000px;margin:2rem auto;padding:0 1rem}"
            "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f4f4;padding:1rem}</style></head>"
            f"<body><h1>SIMULATED AWS REHEARSAL</h1><p>{name} · {run_id}</p>"
            "<p>No AWS scenario activity, mutation or live verification occurred.</p>"
            f"<h2>Stored model result</h2><pre>{payload}</pre></body></html>")


def execute(rt, scenario_id, idempotency_key):
    if rt.settings.mode != "aws" or not rt.settings.dry_run:
        raise conflict("rehearsal_mode_required", "An AWS rehearsal requires AEGIS_MODE=aws and AEGIS_DRY_RUN=true.")
    with rt.exclusive("rehearsal_service.execute"):
        with session_scope() as db:
            prior = db.scalars(select(ScenarioRehearsalRow).where(ScenarioRehearsalRow.idempotency_key == idempotency_key)).first()
            if prior:
                if prior.scenario_id != scenario_id:
                    raise conflict("idempotency_conflict", "This idempotency key belongs to a different scenario.")
                return json.loads(prior.result_json)
        try:
            validate_account(rt.adapter)
            # Discovery is read-only and intentionally bypasses Runtime.environment's shared cache.
            discovered = rt.adapter.discover()
            rt._apply_observed_scps(discovered)
            rehearsal_id = uuid.uuid4().hex[:16]
            result = evaluate(discovered, rt.lab, rt.settings.fixture_dir, scenario_id,
                              known_sessions=known_sessions(), tag=(rt.settings.tag_key, rt.settings.tag_value),
                              rehearsal_id=rehearsal_id)
        except (SafetyError, ValueError) as exc:
            raise ServiceError(412, "rehearsal_precondition_failed", str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 - no result is reported successful on failed discovery
            raise ServiceError(503, "rehearsal_failed", f"Rehearsal could not be completed: {type(exc).__name__}") from exc
        with session_scope() as db:
            db.add(ScenarioRehearsalRow(id=rehearsal_id, idempotency_key=idempotency_key,
                                        scenario_id=scenario_id, result_json=json.dumps(result, default=str)))
        return result
