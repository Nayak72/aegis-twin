"""Conservative evidence prerequisite for a future live workflow.

This check is necessary, not sufficient, for authorization or containment. It does
not start a workflow or make any AWS calls. Read authoritative database columns,
not the event JSON shown in the UI, when checking provenance and attribution.
"""
from __future__ import annotations

import json
import re

from sqlalchemy import select

from ..database import session_scope
from ..models import EventRow, IncidentRow, ScenarioRunRow


def _correlation_progress(db, env_id: str, scenario_id: str, run_id: str, requests: list[dict]) -> tuple[set[str], list[str]]:
    expected_by_id = {request["request_id"]: request for request in requests}
    request_ids = list(expected_by_id.keys())
    correlated = set()
    for event in db.scalars(
        select(EventRow).where(
            EventRow.environment_id == env_id,
            EventRow.run_id == run_id,
            EventRow.scenario_id == scenario_id,
            EventRow.data_source == "live",
            EventRow.outcome == "success",
        )
    ).all():
        try:
            request_id = json.loads(event.normalized_data_json).get("request_id")
        except (ValueError, TypeError, AttributeError):
            continue
        expected = expected_by_id.get(request_id)
        name_matches = expected and (
            event.event_name == expected["event_name"]
            or (
                expected["event_source"] == "lambda.amazonaws.com"
                and expected["event_name"] == "Invoke"
                and re.fullmatch(r"Invoke\d{8}(?:v\d+)?", event.event_name or "") is not None
            )
        )
        if expected and name_matches and event.event_source == expected["event_source"] and event.actor_identity == expected["actor_identity"]:
            correlated.add(request_id)
    missing = [rid for rid in request_ids if rid not in correlated]
    return correlated, missing


def readiness(scenario_id: str, run_id: str) -> dict:
    """Require a current AWS run and wholly live, run-attributed detection evidence."""
    with session_scope() as db:
        run = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
        if not run or run.scenario_id != scenario_id or run.mode != "aws" or not run.active or run.archived:
            return {"ready": False, "reason": "active_aws_run_required"}
        env_id = run.environment_id
        try:
            run_details = json.loads(run.details_json or "{}")
            activity_status = run_details.get("activity_status")
        except (ValueError, TypeError, AttributeError):
            activity_status = None
        if activity_status != "EXECUTED":
            return {"ready": False, "reason": "complete_activity_required"}
        requests = run_details.get("activity_requests")
        if (not isinstance(requests, list) or not requests or any(not isinstance(r, dict) or r.get("outcome") != "ALLOWED"
                or any(not isinstance(r.get(field), str) or not r[field].strip()
                       for field in ("request_id", "event_source", "event_name", "actor_identity")) for r in requests)):
            return {"ready": False, "reason": "activity_request_ids_required"}
        request_ids = [r["request_id"] for r in requests]
        if len(set(request_ids)) != len(request_ids):
            return {"ready": False, "reason": "activity_request_ids_required"}
        correlated, missing = _correlation_progress(db, env_id, scenario_id, run_id, requests)
        progress = {
            "matched_count": len(correlated),
            "expected_count": len(request_ids),
            "missing_request_ids": missing,
        }
        incident = db.get(IncidentRow, run.incident_id) if run.incident_id else None
        if incident is None and run.incident_id is None:
            return {"ready": False, "reason": "detection_pending", **progress}
        if not incident or incident.environment_id != env_id or incident.run_id != run_id or incident.scenario_id != scenario_id or incident.mode != "aws":
            return {"ready": False, "reason": "matching_detection_required", **progress}
        # Match incident_service.run_threat_evidence: simulations combine every detection for this run and identity,
        # even if the run's related_incident_ids list is incomplete. Never validate only the primary detection.
        incidents = db.scalars(
            select(IncidentRow).where(
                IncidentRow.environment_id == env_id,
                IncidentRow.run_id == run_id,
                IncidentRow.affected_identity == incident.affected_identity,
            )
        ).all()
        ids = set()
        for related in incidents:
            if related.scenario_id != scenario_id or related.mode != "aws":
                return {"ready": False, "reason": "matching_detection_required", **progress}
            try:
                evidence = json.loads(related.evidence_json or "{}")
                support = evidence.get("supporting_event_ids")
            except (ValueError, TypeError, AttributeError):
                support = None
            if not isinstance(support, list) or not support or any(not isinstance(i, str) or not i.strip() for i in support):
                return {"ready": False, "reason": "supporting_event_ids_required", **progress}
            if related.id == incident.id and evidence.get("scenario_id") != scenario_id:
                return {"ready": False, "reason": "detection_classification_mismatch", **progress}
            ids.update(support)
        events = db.scalars(select(EventRow).where(EventRow.environment_id == env_id, EventRow.event_id.in_(ids))).all()
        if len(events) != len(ids) or any(e.data_source != "live" or e.run_id != run_id or e.scenario_id != scenario_id
                                          for e in events):
            return {"ready": False, "reason": "live_attributed_support_required", **progress}
        if correlated != set(request_ids):
            return {"ready": False, "reason": "activity_events_pending", **progress}
        return {"ready": True, "reason": "live_detection_evidence_present", "incident_id": incident.id,
                "supporting_event_ids": sorted(ids), "incident_ids": sorted(i.id for i in incidents),
                "activity_request_count": len(request_ids), **progress}
