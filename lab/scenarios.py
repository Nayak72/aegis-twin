"""Controlled Firebase Spark scenario activity runner (non-administrative Firebase user tokens only)."""
from __future__ import annotations

import time
import uuid
from typing import Any


def run_activity(adapter, scenario: dict[str, Any], *, correlation_id: str | None = None) -> dict[str, Any]:
    """Execute bounded controlled scenario activity through the active Firebase/Fixture adapter.

    Never uses Admin SDK to test Security Rules; retained Firebase ID tokens stay strictly in memory.
    """
    results: list[dict[str, Any]] = []
    issued_sessions: list[dict[str, Any]] = []
    activity = list(scenario.get("controlled_activity") or [])

    for step in activity:
        actor = step["identity"]
        call_kind = step["call"]
        cid = correlation_id or f"corr-{uuid.uuid4().hex[:10]}"

        if call_kind == "firestore_get_document":
            for key in step.get("keys", []):
                req_cid = f"{cid}-{len(results)}"
                probe = adapter.probe(
                    {
                        "kind": "firestore_get",
                        "principal": actor,
                        "resource": step.get("resource") or "sensitive-documents",
                        "collection": step.get("collection") or "sensitive_documents",
                        "document_id": key,
                        "correlation_id": req_cid,
                        "evidence_source": "firebase_cloud_response" if adapter.mode == "firebase" else "fixture_simulation",
                    }
                )
                results.append({"step": f"firestore.get {key}", "request_id": req_cid, "outcome": probe.outcome, "detail": probe.detail})

        elif call_kind == "sign_in_and_retain_token":
            req_cid = f"{cid}-{len(results)}"
            target_role = step.get("target_role") or "analytics"
            sess_info = adapter.mint_and_retain_session(actor, target_role, correlation_id=req_cid, exercise=scenario.get("id"))
            issued_sessions.append(sess_info)
            results.append(
                {
                    "step": f"firebase.auth.signInWithPassword ({actor} role={target_role})",
                    "request_id": req_cid,
                    "session_id": sess_info["session_id"],
                    "outcome": "ALLOWED",
                    "detail": f"Signed in as {actor}; genuine Firebase ID token retained strictly in memory.",
                }
            )

        elif call_kind == "firestore_get_with_retained_token":
            sess_id = issued_sessions[-1]["session_id"] if issued_sessions else None
            for key in step.get("keys", []):
                req_cid = f"{cid}-{len(results)}"
                probe = adapter.probe(
                    {
                        "kind": "retained_token_use",
                        "principal": actor,
                        "session_id": sess_id,
                        "resource": step.get("resource") or "customer-records",
                        "collection": step.get("collection") or "customer_records",
                        "document_id": key,
                        "correlation_id": req_cid,
                        "evidence_source": "firebase_cloud_response" if adapter.mode == "firebase" else "fixture_simulation",
                    }
                )
                results.append({"step": f"retained_token.firestore.get {key}", "request_id": req_cid, "outcome": probe.outcome, "detail": probe.detail})

        elif call_kind == "document_service_process":
            req_cid = f"{cid}-{len(results)}"
            cust_id = step.get("customer_id") or "CUST001"
            probe = adapter.probe(
                {
                    "kind": "document_service_invoke",
                    "principal": actor,
                    "resource": "document-service",
                    "customer_id": cust_id,
                    "correlation_id": req_cid,
                }
            )
            results.append({"step": f"document_service.process {cust_id}", "request_id": req_cid, "outcome": probe.outcome, "detail": probe.detail})

        elif call_kind == "document_service_process_burst":
            for idx, cust_id in enumerate(step.get("customer_ids") or []):
                req_cid = f"{cid}-{idx}"
                probe = adapter.probe(
                    {
                        "kind": "document_service_invoke",
                        "principal": actor,
                        "resource": "document-service",
                        "customer_id": cust_id,
                        "correlation_id": req_cid,
                    }
                )
                results.append({"step": f"document_service.process {cust_id}", "request_id": req_cid, "outcome": probe.outcome, "detail": probe.detail})
                time.sleep(0.05)

    return {"results": results, "issued_sessions": issued_sessions}
