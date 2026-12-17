"""Private Cloud Run Document Service for AegisTwin GCP Lab.

Reads only designated synthetic customer records from Firestore and matching
synthetic documents from Cloud Storage using the attached runtime service account.
Supports dependency injection so offline unit tests and Fixture runs never trigger ADC.
"""
from __future__ import annotations

import json
import logging
import os
import re
import uuid
from dataclasses import dataclass
from typing import Any, Protocol

from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

CUSTOMER_ID_RE = re.compile(r"^CUST\d{3,6}$")
log = logging.getLogger("aegistwin.document_service")


class ProcessRequest(BaseModel):
    customer_id: str = Field(min_length=4, max_length=16)
    correlation_id: str | None = Field(default=None, max_length=64)


class DataStoreBackend(Protocol):
    def get_customer(self, customer_id: str) -> dict[str, Any] | None: ...

    def get_document(self, key: str) -> dict[str, Any] | None: ...


class GcpDataStoreBackend:
    """Lazy Google Cloud Storage + Firestore backend initialized only on actual cloud calls."""

    def __init__(self, project_id: str, sensitive_bucket: str, database: str = "(default)") -> None:
        self.project_id = project_id
        self.sensitive_bucket = sensitive_bucket
        self.database = database
        self._fs = None
        self._gcs = None

    def _firestore(self):
        if self._fs is None:
            from google.cloud import firestore

            self._fs = firestore.Client(project=self.project_id, database=self.database)
        return self._fs

    def _storage(self):
        if self._gcs is None:
            from google.cloud import storage

            self._gcs = storage.Client(project=self.project_id)
        return self._gcs

    def get_customer(self, customer_id: str) -> dict[str, Any] | None:
        snap = self._firestore().collection("customers").document(customer_id).get()
        if not snap.exists:
            return None
        return snap.to_dict()

    def get_document(self, key: str) -> dict[str, Any] | None:
        bucket = self._storage().bucket(self.sensitive_bucket)
        blob = bucket.blob(key)
        if not blob.exists():
            return None
        raw = blob.download_as_text(encoding="utf-8")
        return json.loads(raw)


def _emit_structured_log(payload: dict[str, Any]) -> None:
    sanitized = {k: v for k, v in payload.items() if k not in ("authorization", "token", "id_token", "access_token")}
    log.info(json.dumps(sanitized, sort_keys=True, default=str))


def _verify_oidc_caller(authorization: str | None, expected_audience: str | None) -> tuple[str | None, bool]:
    """Verify an OIDC ID token when provided and audience is configured; never trusts raw headers."""
    if not authorization or not authorization.lower().startswith("bearer "):
        return None, False
    token = authorization.split(" ", 1)[1].strip()
    if not token or not expected_audience:
        return None, False
    try:
        from google.auth.transport import requests as auth_requests
        from google.oauth2 import id_token

        claims = id_token.verify_oauth2_token(token, auth_requests.Request(), audience=expected_audience)
        email = claims.get("email")
        verified = bool(claims.get("email_verified", True)) and bool(email)
        return email if verified else None, verified
    except Exception:  # noqa: BLE001
        return None, False


def create_app(
    backend: DataStoreBackend | None = None,
    *,
    expected_audience: str | None = None,
    require_verified_caller: bool = False,
) -> FastAPI:
    app = FastAPI(title="AegisTwin Document Service", version="2.0.0")
    app.state.backend = backend

    def get_backend() -> DataStoreBackend:
        if app.state.backend is None:
            proj = os.environ.get("GCP_PROJECT_ID", "")
            bucket = os.environ.get("GCP_SENSITIVE_BUCKET", "")
            db_name = os.environ.get("GCP_FIRESTORE_DATABASE", "(default)")
            if not proj or not bucket:
                raise HTTPException(status_code=503, detail="Document service storage/database configuration missing.")
            app.state.backend = GcpDataStoreBackend(proj, bucket, db_name)
        return app.state.backend

    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "service": "aegistwin-document-service"}

    @app.post("/process")
    def process_document(
        req: ProcessRequest,
        request: Request,
        authorization: str | None = Header(default=None),
    ):
        cid = req.customer_id.strip().upper()
        corr_id = req.correlation_id or f"corr-{uuid.uuid4().hex[:12]}"
        if not CUSTOMER_ID_RE.match(cid):
            _emit_structured_log(
                {
                    "severity": "WARNING",
                    "service": "document_service",
                    "event": "document_service.invalid_input",
                    "customer_id": cid[:16],
                    "correlation_id": corr_id,
                    "status_code": 400,
                }
            )
            raise HTTPException(status_code=400, detail="Invalid synthetic customer_id format (expected CUSTnnn).")

        aud = expected_audience or os.environ.get("DOCUMENT_SERVICE_AUDIENCE") or None
        caller_email, caller_verified = _verify_oidc_caller(authorization, aud)
        if (require_verified_caller or os.environ.get("REQUIRE_OIDC_VALIDATION", "").lower() == "true") and not caller_verified:
            raise HTTPException(status_code=401, detail="Verified Google OIDC ID token is required.")

        store = get_backend()
        try:
            record = store.get_customer(cid)
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=f"Firestore access denied: {exc}") from exc
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Firestore read failed: {type(exc).__name__}") from exc

        if not isinstance(record, dict) or "customer_id" not in record:
            raise HTTPException(status_code=404, detail=f"Customer record {cid} not found or malformed.")

        doc_file = record.get("document")
        doc_payload = None
        if doc_file:
            key = f"documents/{doc_file}" if not str(doc_file).startswith("documents/") else str(doc_file)
            try:
                doc_payload = store.get_document(key)
            except PermissionError as exc:
                raise HTTPException(status_code=403, detail=f"Cloud Storage access denied: {exc}") from exc
            except Exception as exc:  # noqa: BLE001
                raise HTTPException(status_code=502, detail=f"Cloud Storage read failed: {type(exc).__name__}") from exc
            if doc_payload is None:
                raise HTTPException(status_code=404, detail=f"Synthetic document {key} not found.")

        _emit_structured_log(
            {
                "severity": "INFO",
                "service": "document_service",
                "event": "document_service.process",
                "customer_id": cid,
                "correlation_id": corr_id,
                "authenticated_principal": caller_email,
                "caller_identity_verified": caller_verified,
                "has_document": bool(doc_payload),
                "status_code": 200,
            }
        )
        return {
            "status": "ok",
            "service": "aegistwin-document-service",
            "correlation_id": corr_id,
            "customer_id": cid,
            "record": record,
            "document": doc_payload,
        }

    return app


app = create_app()
