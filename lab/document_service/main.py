"""AegisTwin locally hosted Document Service backed by genuine Cloud Firestore and Firebase Auth.

This service runs locally within FastAPI (never claimed as Cloud Run or serverless).
- Caller requests MUST present a genuine Firebase user ID token checked against
  `lab_entitlements/{uid}` (`document_service_invoke == true`) and `session_controls/{uid}`.
- Firestore document reads (`customer_records` and `sensitive_documents`) use the designated
  runtime identity's (`aegistwin-document`) own Firebase ID token via Firestore REST API —
  never unrestricted Admin SDK access in the request-processing path.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import threading
from typing import Any, Protocol

from fastapi import APIRouter, FastAPI, Header, HTTPException, Request
from pydantic import BaseModel
import requests

from backend.app.adapters.firebase_auth import (
    FIRESTORE_BASE,
    FirebaseAuthError,
    admin_session,
    sign_in_user,
    user_http_session,
    verify_firebase_id_token,
)
from backend.app.adapters.firebase_discovery import decode_firestore_doc
from backend.app.adapters.firebase_evidence import record_telemetry_event
from backend.app.config import Settings, get_settings

SAMPLE_DATA_PATH = Path(__file__).resolve().parents[1] / "sample_data.json"
_RUNTIME_TOKEN_LOCK = threading.Lock()
_RUNTIME_TOKEN_CACHE: dict[str, Any] = {}
_SAFE_DOC_ID_RE = re.compile(r"^[A-Za-z0-9_-][A-Za-z0-9._-]{1,63}$")


def invalidate_runtime_token(project_id: str) -> None:
    with _RUNTIME_TOKEN_LOCK:
        _RUNTIME_TOKEN_CACHE.pop(project_id, None)


def _validate_synthetic_id(value: str, label: str = "customer_id") -> str:
    clean = (value or "").strip()
    if not _SAFE_DOC_ID_RE.fullmatch(clean) or ".." in clean:
        raise HTTPException(status_code=400, detail=f"Invalid {label}; must match synthetic identifier pattern.")
    return clean


class ProcessRequest(BaseModel):
    customer_id: str
    correlation_id: str | None = None


class DocumentDataBackend(Protocol):
    def get_customer(self, customer_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None: ...
    def get_document(self, doc_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None: ...


class FixtureDocumentBackend:
    def __init__(self, sample_path: Path = SAMPLE_DATA_PATH) -> None:
        self.sample_path = sample_path

    def _data(self) -> dict[str, Any]:
        return json.loads(self.sample_path.read_text(encoding="utf-8"))

    def get_customer(self, customer_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None:
        return next((c for c in self._data().get("customers", []) if c["customer_id"] == customer_id), None)

    def get_document(self, doc_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None:
        docs = self._data().get("sensitive_documents") or {}
        if isinstance(docs, dict):
            return docs.get(doc_id)
        return None


class FirebaseDocumentBackend:
    """Reads genuine Cloud Firestore data using the `document` runtime user's Firebase ID token."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.runtime_uid: str = ""

    def _runtime_id_token(self) -> str:
        with _RUNTIME_TOKEN_LOCK:
            cached = _RUNTIME_TOKEN_CACHE.get(self.settings.firebase_project_id)
            now = datetime.now(timezone.utc)
            if cached and cached["expires_at"] > now + timedelta(minutes=5):
                self.runtime_uid = str(cached.get("localId") or "")
                return cached["idToken"]
            try:
                tok = sign_in_user(self.settings, "document", self.settings.document_email)
            except (FirebaseAuthError, requests.RequestException) as exc:
                raise HTTPException(status_code=503, detail=f"Document Service runtime authentication failed ({type(exc).__name__})") from exc
            _RUNTIME_TOKEN_CACHE[self.settings.firebase_project_id] = tok
            self.runtime_uid = str(tok.get("localId") or "")
            return tok["idToken"]

    def _get_doc_as_runtime(self, collection: str, doc_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None:
        pid = self.settings.firebase_project_id
        db = self.settings.firestore_database or "(default)"
        id_token = self._runtime_id_token()
        url = f"{FIRESTORE_BASE}/projects/{pid}/databases/{db}/documents/{collection}/{doc_id}"
        req_ts = datetime.now(timezone.utc).isoformat()
        try:
            resp = user_http_session().get(url, headers={"Authorization": f"Bearer {id_token}"}, timeout=12)
        except requests.RequestException as exc:
            raise HTTPException(status_code=503, detail=f"Downstream Firestore request failed ({type(exc).__name__})") from exc
        resp_ts = datetime.now(timezone.utc).isoformat()
        err_code = None
        if resp.status_code != 200:
            try:
                err_code = str((resp.json().get("error") or {}).get("status") or f"HTTP_{resp.status_code}")
            except Exception:  # noqa: BLE001
                err_code = f"HTTP_{resp.status_code}"
        record_telemetry_event(
            {
                "service_name": "firestore.googleapis.com",
                "operation": "firestore.documents.get",
                "actor_identity": "document",
                "actor_uid": self.runtime_uid,
                "actor_email": self.settings.document_email,
                "target_resources": [collection.replace("_", "-")],
                "document_id": doc_id,
                "http_status": resp.status_code,
                "outcome": "success" if resp.status_code == 200 else "denied",
                "firebase_error_code": err_code,
                "correlation_id": f"{correlation_id}:downstream:{collection}" if correlation_id else None,
                "request_timestamp": req_ts,
                "response_timestamp": resp_ts,
                "source_ip": "127.0.0.1",
                "evidence_source": "firebase_cloud_response",
                "environment_id": self.settings.environment_id,
                "project_id": pid,
            }
        )
        if resp.status_code == 404:
            return None
        if resp.status_code in (401, 403):
            raise HTTPException(
                status_code=503,
                detail=f"Runtime identity denied Firestore access on {collection}/{doc_id} (HTTP {resp.status_code}: {err_code})",
            )
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Firestore read failed (HTTP {resp.status_code})")
        return decode_firestore_doc(resp.json())

    def get_customer(self, customer_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None:
        return self._get_doc_as_runtime("customer_records", customer_id, correlation_id=correlation_id)

    def get_document(self, doc_id: str, *, correlation_id: str | None = None) -> dict[str, Any] | None:
        return self._get_doc_as_runtime("sensitive_documents", doc_id, correlation_id=correlation_id)


def _caller_controls(settings: Settings, uid: str) -> tuple[dict, dict, dict]:
    """Read only the three provisioned control documents in one fresh call."""
    if not uid or "/" in uid or uid in {".", ".."}:
        raise ValueError("Invalid caller UID")
    db = settings.firestore_database or "(default)"
    root = f"projects/{settings.firebase_project_id}/databases/{db}/documents"
    names = (
        f"{root}/lab_entitlements/{uid}",
        f"{root}/session_controls/{uid}",
        f"{root}/lab_configuration/document_service_policy",
    )
    resp = admin_session(settings).post(
        f"{FIRESTORE_BASE}/{root}:batchGet", json={"documents": list(names)}, timeout=10,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"Firestore control lookup failed (HTTP {resp.status_code})")
    # Firestore can return results in any order. A partial response must
    # never turn a missing revocation watermark into an authorization.
    rows = resp.json()
    if not isinstance(rows, list) or len(rows) != len(names):
        raise RuntimeError("Incomplete Firestore control response")
    controls = {}
    for row in rows:
        doc = row.get("found") or {}
        name = doc.get("name")
        if name not in names or name in controls or "error" in row or "missing" in row:
            raise RuntimeError("Required Firestore control document unavailable")
        if not isinstance(doc.get("fields"), dict) or not doc["fields"]:
            raise RuntimeError("Firestore control document has no usable fields")
        controls[name] = decode_firestore_doc(doc)
    return controls[names[0]], controls[names[1]], controls[names[2]]


def _authorize_caller_live(settings: Settings, authorization: str | None, caller_out: dict[str, Any]) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer Firebase ID token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = verify_firebase_id_token(token, settings.firebase_project_id)
    except FirebaseAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    uid = str(claims.get("sub") or claims.get("user_id") or "")
    email = str(claims.get("email") or "").lower()
    caller_out.update({"uid": uid, "email": email})
    if claims.get("aegistwin_lab") is not True or claims.get("email_verified") is not True:
        raise HTTPException(status_code=403, detail="Firebase token lacks required verified aegistwin_lab claim")

    try:
        ent, ctrl, ds_cfg = _caller_controls(settings, uid)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"Caller entitlement or session-control discovery failed ({type(exc).__name__})") from exc
    caller_out["logical_id"] = str(ent.get("logical_id") or "")

    if ent.get("disabled") is True or ctrl.get("disabled") is True:
        raise HTTPException(status_code=403, detail=f"Caller {email or uid} is disabled")

    auth_time = int(claims.get("auth_time") or 0)
    min_auth = int(ctrl.get("min_auth_time") or 0)
    rev_map = ds_cfg.get("revoked_before_by_uid") or {}
    min_rev = int(rev_map.get(uid) or 0)
    watermark = max(min_auth, min_rev)
    if watermark > 0 and auth_time < watermark:
        raise HTTPException(status_code=403, detail="Caller Firebase session revoked by session_controls")

    if ctrl.get("block_elevated_claims") is True and claims.get("elevated_role") is not None:
        raise HTTPException(status_code=403, detail="Elevated session blocked by session_controls")

    if not bool(ent.get("document_service_invoke", False)):
        raise HTTPException(status_code=403, detail=f"Caller {email or uid} lacks document_service_invoke entitlement")

    caller_out["auth_time"] = auth_time
    return caller_out


def create_document_service_router(settings: Settings | None = None) -> APIRouter:
    router = APIRouter(tags=["document-service"])

    def _cfg() -> Settings:
        return settings or get_settings()

    def _backend(cfg: Settings) -> DocumentDataBackend:
        if cfg.is_fixture:
            return FixtureDocumentBackend()
        return FirebaseDocumentBackend(cfg)

    @router.get("/healthz")
    def healthz():
        cfg = _cfg()
        return {
            "status": "ok",
            "service": "document-service",
            "hosting": "local-fastapi",
            "mode": cfg.mode,
            "project_id": cfg.project_id,
        }

    @router.post("/process")
    def process_document(
        req: ProcessRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        cfg = _cfg()
        customer_id = _validate_synthetic_id(req.customer_id, "customer_id")
        req_ts = datetime.now(timezone.utc).isoformat()
        caller_info: dict[str, Any] = {"uid": "", "email": "", "logical_id": ""}

        if not cfg.is_fixture:
            try:
                _authorize_caller_live(cfg, authorization, caller_info)
            except HTTPException as exc:
                resp_ts = datetime.now(timezone.utc).isoformat()
                record_telemetry_event(
                    {
                        "service_name": "document_service",
                        "operation": "document_service.process",
                        "actor_identity": caller_info.get("logical_id") or None,
                        "actor_uid": caller_info.get("uid", ""),
                        "actor_email": caller_info.get("email", ""),
                        "target_resources": ["document-service"],
                        "document_id": customer_id,
                        "http_status": exc.status_code,
                        "outcome": "denied" if exc.status_code in (401, 403) else "failure",
                        "firebase_error_code": "AUTHENTICATION_FAILED" if exc.status_code == 401 else ("DOCUMENT_SERVICE_DENIED" if exc.status_code == 403 else "AUTHORIZATION_DISCOVERY_FAILED"),
                        "correlation_id": req.correlation_id,
                        "request_timestamp": req_ts,
                        "response_timestamp": resp_ts,
                        "source_ip": request.client.host if request.client else "127.0.0.1",
                        "evidence_source": "local_document_service",
                        "environment_id": cfg.environment_id,
                        "project_id": cfg.project_id,
                    }
                )
                raise

        store = _backend(cfg)
        try:
            customer = store.get_customer(customer_id, correlation_id=req.correlation_id)
            if customer is None:
                raise HTTPException(status_code=404, detail=f"Customer record '{customer_id}' not found")

            doc_key = str(customer.get("document") or "").strip()
            doc_payload = None
            if not doc_key:
                raise HTTPException(status_code=503, detail="Customer record has no referenced protected document")
            doc_key = _validate_synthetic_id(doc_key, "document_key")
            doc_payload = store.get_document(doc_key, correlation_id=req.correlation_id)
            if doc_payload is None:
                raise HTTPException(status_code=503, detail=f"Referenced protected document '{doc_key}' is unavailable")
        except HTTPException as exc:
            resp_ts = datetime.now(timezone.utc).isoformat()
            record_telemetry_event(
                {
                    "service_name": "document_service",
                    "operation": "document_service.process",
                    "actor_identity": caller_info.get("logical_id") or "document-caller",
                    "actor_uid": caller_info.get("uid", ""),
                    "actor_email": caller_info.get("email", ""),
                    "target_resources": ["document-service"],
                    "document_id": customer_id,
                    "http_status": exc.status_code,
                    "outcome": "denied" if exc.status_code in (401, 403) else "failed",
                    "firebase_error_code": f"DOWNSTREAM_HTTP_{exc.status_code}",
                    "correlation_id": req.correlation_id,
                    "request_timestamp": req_ts,
                    "response_timestamp": resp_ts,
                    "source_ip": request.client.host if request.client else "127.0.0.1",
                    "evidence_source": "fixture_simulation" if cfg.is_fixture else "local_document_service",
                    "environment_id": cfg.environment_id,
                    "project_id": cfg.project_id,
                }
            )
            raise

        resp_ts = datetime.now(timezone.utc).isoformat()
        record_telemetry_event(
            {
                "service_name": "document_service",
                "operation": "document_service.process",
                "actor_identity": caller_info.get("logical_id") or "document-caller",
                "actor_uid": caller_info.get("uid", ""),
                "actor_email": caller_info.get("email", ""),
                "target_resources": ["document-service"],
                "document_id": customer_id,
                "http_status": 200,
                "outcome": "success",
                "correlation_id": req.correlation_id,
                "request_timestamp": req_ts,
                "response_timestamp": resp_ts,
                "source_ip": request.client.host if request.client else "127.0.0.1",
                "evidence_source": "fixture_simulation" if cfg.is_fixture else "local_document_service",
                "environment_id": cfg.environment_id,
                "project_id": cfg.project_id,
            }
        )

        return {
            "status": "ok",
            "service": "document-service",
            "hosting": "local-fastapi",
            "customer_id": customer_id,
            "record": customer,
            "document_key": doc_key or None,
            "document": doc_payload,
            "downstream_firestore_verified": True,
            "authenticated_caller": caller_info.get("email"),
            "correlation_id": req.correlation_id,
        }

    return router


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="AegisTwin Local Document Service (Firebase Spark)")
    app.include_router(create_document_service_router(settings))
    return app


app = create_app()
