"""Controlled Firebase Spark verification probes for Document Service and Cloud Firestore."""
from __future__ import annotations

import json
from typing import Any
import uuid

import requests


def classify_firebase_http(status_code: int, body_text: str = "") -> tuple[str, str]:
    low = body_text.lower()
    if status_code == 200:
        return "ALLOWED", "HTTP 200 OK"
    if status_code in (401,):
        return "AUTHENTICATION_FAILED", f"Token/auth rejected (HTTP 401): {body_text[:180]}"
    if status_code == 403 or "permission_denied" in low:
        return "ACCESS_DENIED", f"Authorization denied (HTTP {status_code}): {body_text[:180]}"
    if status_code == 404:
        return "MISSING_RESOURCE", f"Resource not found (HTTP 404): {body_text[:180]}"
    if status_code == 429 or "resource_exhausted" in low:
        return "THROTTLED", f"Quota or rate limited (HTTP 429): {body_text[:180]}"
    if status_code >= 500:
        return "APPLICATION_ERROR", f"Service error (HTTP {status_code}): {body_text[:180]}"
    return "UNKNOWN", f"Unexpected HTTP {status_code}: {body_text[:180]}"


def invoke_local_document_service(
    service_url: str,
    id_token: str,
    customer_id: str,
    *,
    correlation_id: str | None = None,
    timeout_seconds: float = 12.0,
) -> dict[str, Any]:
    cid = correlation_id or f"corr-{uuid.uuid4().hex[:10]}"
    url = service_url.rstrip("/") + "/process"
    try:
        resp = requests.post(
            url,
            json={"customer_id": customer_id, "correlation_id": cid},
            headers={"Authorization": f"Bearer {id_token}"},
            timeout=timeout_seconds,
        )
    except Exception as exc:  # noqa: BLE001
        return {"outcome": "NETWORK_ERROR", "detail": f"{type(exc).__name__}: {exc}", "correlation_id": cid}

    if resp.status_code != 200:
        outcome, detail = classify_firebase_http(resp.status_code, resp.text)
        return {"outcome": outcome, "detail": detail, "correlation_id": cid, "http_status": resp.status_code}

    try:
        payload = resp.json()
    except (ValueError, json.JSONDecodeError):
        return {"outcome": "APPLICATION_ERROR", "detail": "Document Service returned non-JSON body", "correlation_id": cid}

    return {
        "outcome": "ALLOWED",
        "detail": f"Document Service returned customer {customer_id} from Firestore",
        "correlation_id": cid,
        "http_status": 200,
        "response": {
            "customer_id": payload.get("customer_id"),
            "document_key": payload.get("document_key"),
        },
    }
