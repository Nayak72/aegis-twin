"""Controlled GCP verification probes for security containment and service availability.

Strict outcome taxonomy:
  ALLOWED | ACCESS_DENIED | SA_DISABLED | INVALID_CREDENTIAL | CREDENTIAL_EXPIRED
  AUTHENTICATION_FAILED | MISSING_RESOURCE | THROTTLED | NETWORK_ERROR | APPLICATION_ERROR | UNKNOWN
"""
from __future__ import annotations

import json
import uuid
from typing import Any


def classify_gcp_error(exc: Exception) -> tuple[str, str]:
    """Classify Google Cloud SDK / HTTP exceptions without equating every 401/403 with IAM containment."""
    msg = str(exc)
    low = msg.lower()
    name = type(exc).__name__
    code = getattr(exc, "code", None) or getattr(getattr(exc, "response", None), "status_code", None)

    if "disabled" in low and "service account" in low:
        return "SA_DISABLED", f"Target service account is disabled ({name})"
    if "expired" in low or "invalid_grant" in low:
        return "CREDENTIAL_EXPIRED", f"Credential expired or revoked ({name})"
    if code == 401 or "unauthenticated" in low:
        return "AUTHENTICATION_FAILED", f"Authentication/token validation failure (401, not IAM policy denial): {msg[:200]}"
    if code == 403 or "permissiondenied" in name.lower() or "forbidden" in name.lower() or "does not have" in low:
        return "ACCESS_DENIED", f"IAM PermissionDenied (403): {msg[:200]}"
    if code == 404 or "notfound" in name.lower():
        return "MISSING_RESOURCE", f"Resource not found (404): {msg[:200]}"
    if code == 429 or "resourceexhausted" in name.lower() or "toomanyrequests" in name.lower():
        return "THROTTLED", f"Rate limited (429): {msg[:200]}"
    if code and int(code) >= 500:
        return "APPLICATION_ERROR", f"Upstream/service error ({code}): {msg[:200]}"
    return "NETWORK_ERROR", f"{name}: {msg[:200]}"


def gcs_get_object(storage_client, bucket_name: str, object_name: str) -> dict[str, Any]:
    try:
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(object_name)
        raw = blob.download_as_bytes()
        return {"outcome": "ALLOWED", "detail": f"GCS object read gs://{bucket_name}/{object_name} ({len(raw)} bytes)", "response": {"bytes": len(raw)}}
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_gcp_error(exc)
        return {"outcome": outcome, "detail": detail}


def firestore_get_customer(firestore_client, customer_id: str, collection: str = "customers") -> dict[str, Any]:
    try:
        snap = firestore_client.collection(collection).document(customer_id).get()
        if not snap.exists:
            return {"outcome": "MISSING_RESOURCE", "detail": f"Firestore document {collection}/{customer_id} not found"}
        data = snap.to_dict() or {}
        if "customer_id" not in data:
            return {"outcome": "APPLICATION_ERROR", "detail": "Firestore document missing expected schema"}
        return {"outcome": "ALLOWED", "detail": f"Firestore read {collection}/{customer_id}", "response": {"customer_id": data["customer_id"]}}
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_gcp_error(exc)
        return {"outcome": outcome, "detail": detail}


def invoke_cloud_run(
    session,
    service_url: str,
    customer_id: str,
    *,
    correlation_id: str | None = None,
    timeout_seconds: float = 15.0,
) -> dict[str, Any]:
    """Authenticated HTTP invocation of the private Cloud Run Document Service + payload validation."""
    cid = correlation_id or f"corr-{uuid.uuid4().hex[:10]}"
    url = service_url.rstrip("/") + "/process"
    try:
        resp = session.post(url, json={"customer_id": customer_id, "correlation_id": cid}, timeout=timeout_seconds)
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_gcp_error(exc)
        return {"outcome": outcome, "detail": detail, "correlation_id": cid}

    if resp.status_code == 401:
        return {"outcome": "AUTHENTICATION_FAILED", "detail": "Cloud Run returned 401 Unauthenticated (token/audience rejected)", "correlation_id": cid}
    if resp.status_code == 403:
        return {"outcome": "ACCESS_DENIED", "detail": "Cloud Run IAM invoker check denied (403)", "correlation_id": cid}
    if resp.status_code == 404:
        return {"outcome": "MISSING_RESOURCE", "detail": f"Cloud Run path/record 404: {resp.text[:160]}", "correlation_id": cid}
    if resp.status_code >= 500:
        return {"outcome": "APPLICATION_ERROR", "detail": f"Cloud Run upstream error HTTP {resp.status_code}: {resp.text[:160]}", "correlation_id": cid}
    if resp.status_code != 200:
        return {"outcome": "APPLICATION_ERROR", "detail": f"Unexpected HTTP {resp.status_code}: {resp.text[:160]}", "correlation_id": cid}

    try:
        payload = resp.json()
    except (ValueError, json.JSONDecodeError):
        return {"outcome": "APPLICATION_ERROR", "detail": "Cloud Run returned non-JSON body", "correlation_id": cid}

    if (
        not isinstance(payload, dict)
        or payload.get("status") != "ok"
        or payload.get("customer_id") != customer_id
        or not isinstance(payload.get("record"), dict)
    ):
        return {"outcome": "APPLICATION_ERROR", "detail": "Cloud Run response failed application contract validation", "response": payload, "correlation_id": cid}

    return {
        "outcome": "ALLOWED",
        "detail": f"Cloud Run invoked and returned validated synthetic record for {customer_id}",
        "correlation_id": cid,
        "response": {
            "status": "ok",
            "customer_id": payload["customer_id"],
            "has_record": bool(payload.get("record")),
            "has_document": payload.get("document") is not None,
        },
    }


def generate_impersonated_access_token(iam_cred_client, target_sa_email: str, lifetime_seconds: int = 600) -> dict[str, Any]:
    """Mint a short-lived GCP access token via IAM Credentials API without persisting the raw token."""
    try:
        from google.protobuf import duration_pb2

        resp = iam_cred_client.generate_access_token(
            name=f"projects/-/serviceAccounts/{target_sa_email}",
            scope=["https://www.googleapis.com/auth/cloud-platform"],
            lifetime=duration_pb2.Duration(seconds=lifetime_seconds),
        )
        return {
            "outcome": "ALLOWED",
            "detail": f"Generated short-lived impersonated access token for {target_sa_email}",
            "_token": resp.access_token,
            "expire_time": resp.expire_time,
        }
    except Exception as exc:  # noqa: BLE001
        outcome, detail = classify_gcp_error(exc)
        return {"outcome": outcome, "detail": detail}
