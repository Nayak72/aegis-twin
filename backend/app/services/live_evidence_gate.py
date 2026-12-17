"""Conservative evidence prerequisite for Live Firebase Spark workflow progression.

Reads authoritative EventRow, IncidentRow, and ScenarioRunRow columns, checking
provider == 'firebase', run scoping, and correlation against recorded controlled activity.
"""
from __future__ import annotations

import json

from sqlalchemy import select

from ..database import session_scope
from ..models import EventRow, IncidentRow, ScenarioRunRow


def _operation_matches(event: EventRow, expected: dict) -> bool:
    exp_op = expected.get("operation") or expected.get("event_name") or ""
    if event.event_name == exp_op:
        return True
    if exp_op in ("firestore.get", "firestore_get") and event.event_name == "firestore.documents.get":
        return True
    if exp_op in ("document_service.process", "document_service.invoke") and event.event_name in (
        "document_service.process",
        "document_service.invoke",
    ):
        return True
    return False


def _correlation_progress(db, env_id: str, scenario_id: str, run_id: str, requests: list[dict]) -> tuple[set[str], list[str]]:
    expected_by_id = {request["request_id"]: request for request in requests}
    request_ids = list(expected_by_id.keys())
    correlated: set[str] = set()
    for event in db.scalars(
        select(EventRow).where(
            EventRow.environment_id == env_id,
            EventRow.run_id == run_id,
            EventRow.scenario_id == scenario_id,
            EventRow.data_source == "live",
            EventRow.provider == "firebase",
            EventRow.outcome == "success",
        )
    ).all():
        try:
            ndata = json.loads(event.normalized_data_json)
            req_id = ndata.get("correlation_id") or ndata.get("request_id")
        except (ValueError, TypeError, AttributeError):
            continue
        expected = expected_by_id.get(req_id)
        if (expected and _operation_matches(event, expected) and event.actor_identity == expected["actor_identity"]
                and (not expected.get("actor_uid") or ndata.get("actor_uid") == expected["actor_uid"])
                and (not expected.get("document_id") or ndata.get("document_id") == expected["document_id"])
                and (not expected.get("resource") or expected["resource"] in (ndata.get("target_resources") or []))
                and ndata.get("project_id") == run_project_id(env_id)):
            correlated.add(req_id)
    missing = [rid for rid in request_ids if rid not in correlated]
    return correlated, missing


def run_project_id(environment_id: str) -> str:
    return environment_id.removeprefix("firebase:")


def readiness(scenario_id: str, run_id: str) -> dict:
    """Require an active Live Firebase run and live, run-attributed Firebase detection evidence."""
    with session_scope() as db:
        run = db.scalars(select(ScenarioRunRow).where(ScenarioRunRow.run_id == run_id)).first()
        if not run or run.scenario_id != scenario_id or run.mode != "firebase" or not run.active or run.archived:
            return {"ready": False, "reason": "active_firebase_run_required"}
        env_id = run.environment_id
        try:
            run_details = json.loads(run.details_json or "{}")
            activity_status = run_details.get("activity_status")
        except (ValueError, TypeError, AttributeError):
            activity_status = None
        if activity_status != "EXECUTED":
            return {"ready": False, "reason": "complete_activity_required"}
        requests = run_details.get("activity_requests")
        if (
            not isinstance(requests, list)
            or not requests
            or any(
                not isinstance(r, dict)
                or r.get("outcome") != "ALLOWED"
                or not isinstance(r.get("request_id"), str)
                or not r["request_id"].strip()
                or not isinstance(r.get("actor_identity"), str)
                or not r["actor_identity"].strip()
                for r in requests
            )
        ):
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
        if (
            not incident
            or incident.environment_id != env_id
            or incident.run_id != run_id
            or incident.scenario_id != scenario_id
            or incident.mode != "firebase"
        ):
            return {"ready": False, "reason": "matching_detection_required", **progress}

        incidents = db.scalars(
            select(IncidentRow).where(
                IncidentRow.environment_id == env_id,
                IncidentRow.run_id == run_id,
                IncidentRow.affected_identity == incident.affected_identity,
            )
        ).all()
        ids = set()
        for related in incidents:
            if related.scenario_id != scenario_id or related.mode != "firebase":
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
        if len(events) != len(ids) or any(
            e.data_source != "live" or e.provider != "firebase" or e.run_id != run_id or e.scenario_id != scenario_id for e in events
        ):
            return {"ready": False, "reason": "live_attributed_support_required", **progress}
        if correlated != set(request_ids):
            return {"ready": False, "reason": "activity_events_pending", **progress}
        return {
            "ready": True,
            "reason": "live_detection_evidence_present",
            "incident_id": incident.id,
            "supporting_event_ids": sorted(ids),
            "incident_ids": sorted(i.id for i in incidents),
            "activity_request_count": len(request_ids),
            **progress,
        }
