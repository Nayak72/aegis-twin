"""Independent non-administrative Firebase user ID token verification probes."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import requests

from ..config import Settings
from ..core.lab_model import IDENTITY_IDS, LabMap, utcnow
from .firebase_auth import (
    FIRESTORE_BASE,
    FirebaseAuthError,
    get_retained_session_token,
    sign_in_user,
    user_http_session,
)
from .firebase_evidence import record_telemetry_event
from .fixture import ProbeResult


def _emit_probe_event(
    adapter,
    *,
    service_name: str,
    operation: str,
    principal: str,
    uid: str,
    email: str,
    resource: str,
    collection: str = "",
    document_id: str | None = None,
    http_status: int,
    outcome: str,
    firebase_error: str = "",
    correlation_id: str | None = None,
    credential_ref: str | None = None,
    evidence_source: str = "verification_probe",
) -> None:
    now_iso = utcnow().isoformat()
    record_telemetry_event(
        {
            "service_name": service_name,
            "operation": operation,
            "actor_identity": principal,
            "actor_uid": uid,
            "actor_email": email,
            "target_resources": [resource],
            "collection": collection,
            "document_id": document_id,
            "resource_name": f"{collection}/{document_id}" if (collection and document_id) else resource,
            "http_status": http_status,
            "firebase_error_code": firebase_error or None,
            "outcome": outcome,
            "request_timestamp": now_iso,
            "response_timestamp": now_iso,
            "correlation_id": correlation_id,
            "credential_ref": credential_ref,
            "evidence_source": evidence_source,
            "project_id": adapter.settings.firebase_project_id,
        }
    )


def _firestore_get_with_user_token(
    settings: Settings,
    *,
    id_token: str,
    collection: str,
    document_id: str,
) -> tuple[int, dict[str, Any], str]:
    """Execute a genuine Firestore REST GET using ONLY a non-admin Firebase user ID token."""
    pid = settings.firebase_project_id
    db = settings.firestore_database or "(default)"
    url = f"{FIRESTORE_BASE}/projects/{pid}/databases/{db}/documents/{collection}/{document_id}"
    resp = user_http_session().get(
        url,
        headers={"Authorization": f"Bearer {id_token}"},
        timeout=12,
    )
    err_code = ""
    body: dict[str, Any] = {}
    try:
        body = resp.json()
        err_code = str((body.get("error") or {}).get("status") or "")
    except Exception:  # noqa: BLE001
        body = {}
    return resp.status_code, body, err_code


def _classify_http_status(
    code: int,
    err_code: str,
    body: dict[str, Any],
    *,
    expect_firestore_doc: bool = False,
    expect_doc_service_ok: bool = False,
) -> tuple[str, str, str]:
    """Return canonical `(probe_outcome, event_outcome, reason_note)` distinguishing auth, authz, quota, and payload errors."""
    err_upper = (err_code or "").upper()
    detail_text = str(body.get("detail") or (body.get("error") or {}).get("message") or "")
    detail_upper = detail_text.upper()

    if code == 200:
        if expect_firestore_doc and not (isinstance(body, dict) and "name" in body and "fields" in body):
            return "APPLICATION_ERROR", "failure", "HTTP 200 response did not contain a valid Firestore document payload."
        if expect_doc_service_ok and not (
            isinstance(body, dict)
            and body.get("status") == "ok"
            and isinstance(body.get("record"), dict)
            and isinstance(body.get("document"), dict)
            and bool(body.get("document_key"))
            and body.get("downstream_firestore_verified") is True
        ):
            return "APPLICATION_ERROR", "failure", "HTTP 200 response did not confirm verified downstream Firestore read."
        return "ALLOWED", "success", ""

    if code == 401 or "UNAUTHENTICATED" in err_upper:
        if "EXPIRED" in detail_upper or "TOKEN_EXPIRED" in detail_upper:
            return "CREDENTIAL_EXPIRED", "denied", f"HTTP {code} Firebase ID token expired ({detail_text or err_code})."
        return "AUTHENTICATION_FAILED", "denied", f"HTTP {code} authentication failed ({detail_text or err_code or 'UNAUTHENTICATED'})."

    if code == 429 or "RESOURCE_EXHAUSTED" in err_upper or "QUOTA" in detail_upper:
        return "THROTTLED", "failure", f"HTTP {code} quota/rate limit reached ({err_code or detail_text})."

    if code == 403:
        if "BILLING" in detail_upper or "SERVICE_DISABLED" in err_upper or "QUOTA" in err_upper:
            return "APPLICATION_ERROR", "failure", f"HTTP 403 non-authorization failure ({err_code}: {detail_text})."
        if expect_firestore_doc and "MISSING OR INSUFFICIENT PERMISSIONS" in detail_upper:
            return "ACCESS_DENIED", "denied", "Firestore Security Rules denied the request."
        if expect_doc_service_ok and any(reason in detail_upper for reason in (
            "LACKS DOCUMENT_SERVICE_INVOKE ENTITLEMENT", "SESSION REVOKED BY SESSION_CONTROLS",
            "ELEVATED SESSION BLOCKED BY SESSION_CONTROLS", " IS DISABLED",
        )):
            return "ACCESS_DENIED", "denied", f"Document Service caller authorization denied the request: {detail_text}"
        return "APPLICATION_ERROR", "failure", f"HTTP 403 authorization cause is inconclusive ({err_code}: {detail_text})."

    if code == 404 or "NOT_FOUND" in err_upper:
        return "MISSING_RESOURCE", "failure", f"HTTP 404 resource not found ({detail_text or err_code})."

    return "APPLICATION_ERROR", "failure", f"HTTP {code} ({err_code or detail_text})."


def _invoke_local_doc_service(
    settings: Settings,
    *,
    id_token: str,
    customer_id: str,
    correlation_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    """Invoke the locally hosted Document Service over HTTP with a genuine caller Firebase ID token."""
    base = (settings.local_document_service_url or "").rstrip("/")
    parsed = urlsplit(base)
    if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}
            or parsed.port != settings.backend_port or parsed.path != "/document-service" or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise RuntimeError(f"Refusing to send Firebase ID token to non-local Document Service URL: {base!r}")

    url = f"{base}/process"
    payload = {"customer_id": customer_id}
    if correlation_id:
        payload["correlation_id"] = correlation_id
    headers = {"Authorization": f"Bearer {id_token}"}

    try:
        resp = user_http_session().post(url, json=payload, headers=headers, timeout=(3, settings.document_service_timeout_seconds), allow_redirects=False)
        try:
            body = resp.json()
        except Exception:  # noqa: BLE001
            body = {"detail": resp.text[:240]}
        return resp.status_code, body
    except requests.RequestException as exc:
        raise RuntimeError(f"Local Document Service HTTP endpoint unavailable at {url}: {exc}") from exc


def run_probe(adapter, spec: dict[str, Any]) -> ProbeResult:
    """Verify actual Firebase Security Rules or Document Service authorization using non-admin user ID tokens."""
    settings: Settings = adapter.settings
    lab: LabMap = adapter.lab
    kind = spec.get("kind") or "firestore_get"
    principal = spec.get("principal") or (spec.get("session").identity_id if spec.get("session") else "reports")
    correlation_id = spec.get("correlation_id")

    if hasattr(adapter, "record_cloud_ops"):
        qkind = spec.get("quota_kind") or "probe"
        estimated = 7 if kind == "document_service_invoke" else (1 if kind == "retained_token_use" else 2)
        allowed_quota, quota_msg = adapter.record_cloud_ops(qkind, 1, run_id=spec.get("run_id"), estimated_ops=estimated)
        if not allowed_quota:
            return ProbeResult(outcome="THROTTLED", detail=quota_msg, source="spark-quota-guard")

    # 1. Retained ID token probe (Scenario 2) — NEVER refreshes token
    if kind == "retained_token_use":
        sess = spec.get("session")
        sess_id = sess.id if sess is not None else spec.get("session_id")
        entry = get_retained_session_token(str(sess_id or ""))
        if entry is None:
            return ProbeResult(
                outcome="NO_TEST_CREDENTIALS",
                detail="Retained Firebase ID token is unavailable in memory (likely cleared by backend restart); cannot verify stale token outcome deterministically.",
                source="firebase-auth-memory",
            )
        now_dt = datetime.now(timezone.utc)
        if entry.get("expires_at") and now_dt >= entry["expires_at"]:
            return ProbeResult(
                outcome="CREDENTIAL_EXPIRED",
                detail="Retained Firebase ID token exceeded its 1-hour lifetime.",
                source="firebase-cloud-response",
            )
        collection = spec.get("collection") or "customer_records"
        doc_id = spec.get("document_id") or "CUST001"
        try:
            code, body, err_code = _firestore_get_with_user_token(
                settings,
                id_token=entry["id_token"],
                collection=collection,
                document_id=doc_id,
            )
        except Exception as exc:  # noqa: BLE001
            return ProbeResult(outcome="NETWORK_ERROR", detail=f"Firestore probe error: {type(exc).__name__}", source="firebase-cloud-response")

        outcome, ev_outcome, note = _classify_http_status(code, err_code, body, expect_firestore_doc=True)
        if outcome == "ALLOWED":
            detail = f"Retained Firebase ID token STILL ALLOWED to read {collection}/{doc_id} (HTTP 200)."
        elif outcome == "ACCESS_DENIED":
            detail = f"Firestore Security Rules denied retained ID token on {collection}/{doc_id} ({note})."
        else:
            detail = f"Retained ID token probe inconclusive on {collection}/{doc_id}: {note}"

        _emit_probe_event(
            adapter,
            service_name="firestore.googleapis.com",
            operation="firestore.documents.get",
            principal=principal,
            uid=entry.get("uid", ""),
            email=entry.get("email", ""),
            resource=spec.get("resource") or "customer-records",
            collection=collection,
            document_id=doc_id,
            http_status=code,
            outcome=ev_outcome,
            firebase_error=err_code,
            correlation_id=correlation_id,
            credential_ref=str(sess_id),
            evidence_source=spec.get("evidence_source") or "verification_probe",
        )
        return ProbeResult(outcome=outcome, detail=detail, response={"http_status": code, "firebase_error_code": err_code}, source="firebase-cloud-response")

    # 2. Sign in freshly as synthetic Firebase user (no Admin SDK!)
    if principal not in IDENTITY_IDS:
        return ProbeResult(outcome="UNKNOWN", detail=f"Unsupported probe identity '{principal}'", source="firebase-auth")

    try:
        tok_info = sign_in_user(settings, principal, lab.identity_email(principal))
    except FirebaseAuthError as exc:
        code = getattr(exc, "error_code", "")
        msg = str(exc).upper()
        if code == "USER_DISABLED" or "USER_DISABLED" in msg:
            _emit_probe_event(
                adapter,
                service_name="identitytoolkit.googleapis.com",
                operation="firebase.auth.signInWithPassword",
                principal=principal,
                uid=lab.identity_uid(principal),
                email=lab.identity_email(principal),
                resource=spec.get("resource") or principal,
                http_status=400,
                outcome="denied",
                firebase_error="USER_DISABLED",
                correlation_id=correlation_id,
                evidence_source=spec.get("evidence_source") or "verification_probe",
            )
            return ProbeResult(outcome="USER_DISABLED", detail=f"Firebase user {principal} disabled (USER_DISABLED).", source="firebase-auth")
        if code == "THROTTLED" or "TOO_MANY_ATTEMPTS" in msg:
            return ProbeResult(outcome="THROTTLED", detail=f"Firebase sign-in throttled for {principal}: {exc}", source="firebase-auth")
        if code == "INVALID_CREDENTIALS":
            return ProbeResult(outcome="INVALID_CREDENTIAL", detail=f"Synthetic credentials invalid for {principal}: {exc}", source="firebase-auth")
        if "NO" in msg and "CREDENTIALS" in msg:
            return ProbeResult(outcome="NO_TEST_CREDENTIALS", detail=str(exc), source="firebase-auth")
        return ProbeResult(outcome="AUTHENTICATION_FAILED", detail=f"Firebase sign-in failed for {principal}: {exc}", source="firebase-auth")
    except Exception as exc:  # noqa: BLE001
        return ProbeResult(outcome="NETWORK_ERROR", detail=f"Firebase sign-in network error: {type(exc).__name__}", source="firebase-auth")

    id_token = tok_info["idToken"]
    uid = tok_info["localId"]
    email = tok_info["email"]

    # 3. Direct Firestore Security Rules probe
    if kind == "firestore_get":
        collection = spec.get("collection") or "sensitive_documents"
        doc_id = spec.get("document_id") or "customer001.json"
        try:
            code, _body, err_code = _firestore_get_with_user_token(
                settings,
                id_token=id_token,
                collection=collection,
                document_id=doc_id,
            )
        except Exception as exc:  # noqa: BLE001
            return ProbeResult(outcome="NETWORK_ERROR", detail=f"Firestore HTTP error: {type(exc).__name__}", source="firebase-cloud-response")

        outcome, ev_outcome, note = _classify_http_status(code, err_code, _body, expect_firestore_doc=True)
        if outcome == "ALLOWED":
            detail = f"Firestore allowed {principal} GET {collection}/{doc_id} (HTTP 200)."
        elif outcome == "ACCESS_DENIED":
            detail = f"Firestore Security Rules denied {principal} GET {collection}/{doc_id} ({note})."
        else:
            detail = f"Firestore probe {principal} GET {collection}/{doc_id}: {note}"

        _emit_probe_event(
            adapter,
            service_name="firestore.googleapis.com",
            operation="firestore.documents.get",
            principal=principal,
            uid=uid,
            email=email,
            resource=spec.get("resource") or collection.replace("_", "-"),
            collection=collection,
            document_id=doc_id,
            http_status=code,
            outcome=ev_outcome,
            firebase_error=err_code,
            correlation_id=correlation_id,
            evidence_source=spec.get("evidence_source") or "verification_probe",
        )
        return ProbeResult(outcome=outcome, detail=detail, response={"http_status": code, "firebase_error_code": err_code}, source="firebase-cloud-response")

    # 4. Local Document Service HTTP invoke probe
    if kind == "document_service_invoke":
        customer_id = spec.get("customer_id") or "CUST001"
        try:
            code, body = _invoke_local_doc_service(
                settings,
                id_token=id_token,
                customer_id=customer_id,
                correlation_id=correlation_id,
            )
        except Exception as exc:  # noqa: BLE001
            return ProbeResult(outcome="NETWORK_ERROR", detail=str(exc), source="local-document-service")

        outcome, ev_outcome, note = _classify_http_status(
            code,
            str(body.get("firebase_error_code") or ""),
            body if isinstance(body, dict) else {},
            expect_doc_service_ok=True,
        )
        if outcome == "ALLOWED":
            detail = f"Local Document Service authorized {principal} and verified downstream Cloud Firestore read for {customer_id} (HTTP 200)."
        elif outcome == "ACCESS_DENIED":
            detail = f"Local Document Service rejected {principal} (HTTP {code}: {body.get('detail', 'denied')})."
        else:
            detail = f"Local Document Service probe inconclusive for {principal} ({note})."

        return ProbeResult(outcome=outcome, detail=detail, response={"http_status": code, "body": body}, source="local-document-service")

    return ProbeResult(outcome="UNKNOWN", detail=f"Unsupported probe kind '{kind}'", source="firebase-verification")
