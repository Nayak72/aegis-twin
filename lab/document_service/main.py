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
    verify_firebase_id_token,
)
from backend.app.adapters.firebase_discovery import decode_firestore_doc, get_firestore_doc_admin
from backend.app.adapters.firebase_evidence import record_telemetry_event
from backend.app.config import Settings, get_settings

SAMPLE_DATA_PATH = Path(__file__).resolve().parents[1] / "sample_data.json"
_RUNTIME_TOKEN_LOCK = threading.Lock()
_RUNTIME_TOKEN_CACHE: dict[str, Any] = {}


class ProcessRequest(BaseModel):
    customer_id: str
    correlation_id: str | None = None


class DocumentDataBackend(Protocol):
    def get_customer(self, customer_id: str) -> dict[str, Any] | None: ...
    def get_document(self, doc_id: str) -> dict[str, Any] | None: ...


class FixtureDocumentBackend:
    def __init__(self, sample_path: Path = SAMPLE_DATA_PATH) -> None:
        self.sample_path = sample_path

    def _data(self) -> dict[str, Any]:
        return json.loads(self.sample_path.read_text(encoding="utf-8"))

    def get_customer(self, customer_id: str) -> dict[str, Any] | None:
        return next((c for c in self._data().get("customers", []) if c["customer_id"] == customer_id), None)

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        docs = self._data().get("sensitive_documents") or {}
        if isinstance(docs, dict):
            return docs.get(doc_id)
        return None


class FirebaseDocumentBackend:
    """Reads genuine Cloud Firestore data using the `document` runtime user's Firebase ID token."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def _runtime_id_token(self) -> str:
        with _RUNTIME_TOKEN_LOCK:
            cached = _RUNTIME_TOKEN_CACHE.get(self.settings.firebase_project_id)
            now = datetime.now(timezone.utc)
            if cached and cached["expires_at"] > now + timedelta(minutes=5):
                return cached["idToken"]
            tok = sign_in_user(self.settings, "document", self.settings.document_email)
            _RUNTIME_TOKEN_CACHE[self.settings.firebase_project_id] = tok
            return tok["idToken"]

    def _get_doc_as_runtime(self, collection: str, doc_id: str) -> dict[str, Any] | None:
        pid = self.settings.firebase_project_id
        db = self.settings.firestore_database or "(default)"
        id_token = self._runtime_id_token()
        url = f"{FIRESTORE_BASE}/projects/{pid}/databases/{db}/documents/{collection}/{doc_id}"
        resp = requests.get(url, headers={"Authorization": f"Bearer {id_token}"}, timeout=12)
        if resp.status_code == 404:
            return None
        if resp.status_code in (401, 403):
            raise HTTPException(status_code=503, detail=f"Runtime identity denied Firestore access on {collection}/{doc_id} (HTTP {resp.status_code})")
        if resp.status_code != 200:
            raise HTTPException(status_code=502, detail=f"Firestore read failed (HTTP {resp.status_code})")
        return decode_firestore_doc(resp.json())

    def get_customer(self, customer_id: str) -> dict[str, Any] | None:
        return self._get_doc_as_runtime("customer_records", customer_id)

    def get_document(self, doc_id: str) -> dict[str, Any] | None:
        return self._get_doc_as_runtime("sensitive_documents", doc_id)


def _authorize_caller_live(settings: Settings, authorization: str | None) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer Firebase ID token")
    token = authorization.split(" ", 1)[1].strip()
    try:
        claims = verify_firebase_id_token(token, settings.firebase_project_id)
    except FirebaseAuthError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc

    uid = str(claims.get("sub") or claims.get("user_id") or "")
    email = str(claims.get("email") or "").lower()
    if claims.get("aegistwin_lab") is not True or claims.get("email_verified") is not True:
        raise HTTPException(status_code=403, detail="Firebase token lacks required verified aegistwin_lab claim")

    sess = admin_session(settings)
    pid = settings.firebase_project_id
    db = settings.firestore_database or "(default)"
    ent = get_firestore_doc_admin(sess, pid, db, "lab_entitlements", uid) or {}
    ctrl = get_firestore_doc_admin(sess, pid, db, "session_controls", uid) or {}
    ds_cfg = get_firestore_doc_admin(sess, pid, db, "lab_configuration", "document_service_policy") or {}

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

    return {
        "uid": uid,
        "email": email,
        "logical_id": str(ent.get("logical_id") or ""),
        "auth_time": auth_time,
    }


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
        now_iso = datetime.now(timezone.utc).isoformat()
        caller_info = {"uid": "", "email": "", "logical_id": "unknown"}

        if not cfg.is_fixture:
            try:
                caller_info = _authorize_caller_live(cfg, authorization)
            except HTTPException as exc:
                record_telemetry_event(
                    {
                        "service_name": "document_service",
                        "operation": "document_service.process",
                        "actor_identity": caller_info.get("logical_id") or None,
                        "actor_uid": caller_info.get("uid", ""),
                        "actor_email": caller_info.get("email", ""),
                        "target_resources": ["document-service"],
                        "document_id": req.customer_id,
                        "http_status": exc.status_code,
                        "outcome": "denied",
                        "firebase_error_code": "DOCUMENT_SERVICE_DENIED",
                        "correlation_id": req.correlation_id,
                        "request_timestamp": now_iso,
                        "response_timestamp": now_iso,
                        "source_ip": request.client.host if request.client else "127.0.0.1",
                        "evidence_source": "local_document_service",
                        "project_id": cfg.project_id,
                    }
                )
                raise

        store = _backend(cfg)
        customer = store.get_customer(req.customer_id)
        if customer is None:
            raise HTTPException(status_code=404, detail=f"Customer record '{req.customer_id}' not found")

        doc_payload = None
        if customer.get("document"):
            doc_payload = store.get_document(str(customer["document"]))

        record_telemetry_event(
            {
                "service_name": "document_service",
                "operation": "document_service.process",
                "actor_identity": caller_info.get("logical_id") or "document-caller",
                "actor_uid": caller_info.get("uid", ""),
                "actor_email": caller_info.get("email", ""),
                "target_resources": ["document-service"],
                "document_id": req.customer_id,
                "http_status": 200,
                "outcome": "success",
                "correlation_id": req.correlation_id,
                "request_timestamp": now_iso,
                "response_timestamp": now_iso,
                "source_ip": request.client.host if request.client else "127.0.0.1",
                "evidence_source": "fixture_simulation" if cfg.is_fixture else "local_document_service",
                "project_id": cfg.project_id,
            }
        )

        return {
            "status": "ok",
            "service": "document-service",
            "hosting": "local-fastapi",
            "customer_id": req.customer_id,
            "record": customer,
            "document_key": customer.get("document"),
            "document": doc_payload,
            "authenticated_caller": caller_info.get("email"),
            "correlation_id": req.correlation_id,
        }

    return router


def create_app(settings: Settings | None = None) -> FastAPI:
    app = FastAPI(title="AegisTwin Local Document Service (Firebase Spark)")
    app.include_router(create_document_service_router(settings))
    return app


app = create_app()
