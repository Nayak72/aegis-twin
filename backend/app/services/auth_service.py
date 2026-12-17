"""Hardened application operator session authentication (distinct from the GCP execution principal).

Provides:
- Cryptographically random session identifiers & CSRF tokens (SHA-256 hashed at rest).
- Server-side session expiry, logout/revocation, and single-cookie delivery (HttpOnly, SameSite=Strict, Secure on HTTPS).
- Origin / Referer validation and login failure rate limiting.
- Honest audit identity when a shared operator secret is configured.
- Fail-closed enforcement for all Live GCP mutation endpoints when authentication is missing or expired.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import urlparse

from fastapi import Request, Response
from sqlalchemy import select

from ..config import Settings
from ..core.lab_model import utcnow
from ..database import session_scope
from ..errors import ServiceError
from ..models import OperatorSessionRow

SESSION_COOKIE_NAME = "aegis_operator_session"
CSRF_HEADER_NAME = "x-aegistwin-csrf"

_MAX_FAILED_LOGINS = 5
_RATE_WINDOW_SECONDS = 60.0
_rate_lock = threading.Lock()
_failed_attempts: dict[str, list[float]] = {}


@dataclass(frozen=True)
class OperatorContext:
    authenticated: bool
    operator_name: str
    auth_method: str
    session_id: str | None
    is_simulated: bool = False
    expires_at: str | None = None


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def _client_key(request: Request) -> str:
    return (request.client.host if request.client else None) or "local"


def _check_rate_limit(key: str) -> None:
    now = time.monotonic()
    with _rate_lock:
        recent = [t for t in _failed_attempts.get(key, []) if now - t < _RATE_WINDOW_SECONDS]
        _failed_attempts[key] = recent
        if len(recent) >= _MAX_FAILED_LOGINS:
            raise ServiceError(
                429,
                "login_rate_limited",
                "Too many failed authentication attempts; wait before retrying.",
                {"retry_after_seconds": int(_RATE_WINDOW_SECONDS)},
            )


def _record_login_failure(key: str) -> None:
    now = time.monotonic()
    with _rate_lock:
        recent = [t for t in _failed_attempts.get(key, []) if now - t < _RATE_WINDOW_SECONDS]
        recent.append(now)
        _failed_attempts[key] = recent


def _clear_login_failures(key: str) -> None:
    with _rate_lock:
        _failed_attempts.pop(key, None)


def clear_rate_limits_for_tests() -> None:
    with _rate_lock:
        _failed_attempts.clear()


def allowed_origins(settings: Settings) -> set[str]:
    base = settings.frontend_url.rstrip("/")
    origins = {base}
    if "localhost" in base:
        origins.add(base.replace("localhost", "127.0.0.1"))
    elif "127.0.0.1" in base:
        origins.add(base.replace("127.0.0.1", "localhost"))
    backend_http = f"http://{settings.backend_host}:{settings.backend_port}"
    origins.add(backend_http)
    if settings.backend_host == "127.0.0.1":
        origins.add(f"http://localhost:{settings.backend_port}")
    return origins


def validate_origin(request: Request, settings: Settings) -> str | None:
    allowed = allowed_origins(settings)
    origin = request.headers.get("origin")
    if origin:
        norm = origin.rstrip("/")
        if norm not in allowed:
            raise ServiceError(403, "origin_denied", f"Origin {norm!r} is not authorized.", {"origin": norm})
        return norm
    referer = request.headers.get("referer")
    if referer:
        parsed = urlparse(referer)
        ref_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")
        if ref_origin not in allowed:
            raise ServiceError(403, "origin_denied", f"Referer origin {ref_origin!r} is not authorized.", {"origin": ref_origin})
        return ref_origin
    return None


def _derive_csrf(raw_token: str, settings: Settings, row_id: str) -> str:
    key = (settings.effective_operator_secret or row_id).encode("utf-8")
    return hmac.new(key, f"{row_id}:{_sha256(raw_token)}".encode("utf-8"), hashlib.sha256).hexdigest()[:40]


def _active_session_from_token(raw_token: str | None) -> OperatorSessionRow | None:
    if not raw_token:
        return None
    token_hash = _sha256(raw_token)
    now = utcnow()
    with session_scope() as db:
        row = db.scalars(select(OperatorSessionRow).where(OperatorSessionRow.token_hash == token_hash)).first()
        if row is None:
            return None
        exp = row.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=now.tzinfo)
        if row.revoked_at is not None or exp <= now:
            return None
        row.last_seen_at = now
        return row


def session_is_active(session_id: str | None) -> bool:
    """True iff the operator session row exists, is not revoked and has not expired (mutation-boundary check)."""
    if not session_id:
        return False
    now = utcnow()
    with session_scope() as db:
        row = db.get(OperatorSessionRow, session_id)
        if row is None or row.revoked_at is not None:
            return False
        exp = row.expires_at if row.expires_at.tzinfo is not None else row.expires_at.replace(tzinfo=now.tzinfo)
        return exp > now


def login_operator(
    request: Request,
    response: Response,
    settings: Settings,
    *,
    operator_name: str,
    secret: str,
) -> dict:
    origin = validate_origin(request, settings)
    key = _client_key(request)
    _check_rate_limit(key)

    configured_secret = settings.effective_operator_secret
    if not configured_secret:
        raise ServiceError(
            503,
            "operator_auth_unavailable",
            "Live Firebase operator authentication secret is not configured (set AEGIS_OPERATOR_SECRET or AEGIS_API_TOKEN).",
        )

    if not hmac.compare_digest(secret.encode("utf-8"), configured_secret.encode("utf-8")):
        _record_login_failure(key)
        raise ServiceError(401, "invalid_credentials", "Invalid operator secret.")

    _clear_login_failures(key)
    raw_token = secrets.token_urlsafe(32)
    session_id = f"opsess-{secrets.token_hex(12)}"
    raw_csrf = _derive_csrf(raw_token, settings, session_id)
    now = utcnow()
    expires = now + timedelta(seconds=max(60, settings.session_ttl_seconds))
    method = settings.operator_auth_method

    with session_scope() as db:
        db.add(
            OperatorSessionRow(
                id=session_id,
                token_hash=_sha256(raw_token),
                csrf_token_hash=_sha256(raw_csrf),
                operator_name=operator_name.strip(),
                auth_method=method,
                client_origin=origin,
                created_at=now,
                expires_at=expires,
                revoked_at=None,
                last_seen_at=now,
            )
        )

    secure_cookie = settings.should_use_secure_cookie(request.url.scheme)
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="strict",
        secure=secure_cookie,
        max_age=max(60, settings.session_ttl_seconds),
        path="/",
    )
    return {
        "authenticated": True,
        "session_id": session_id,
        "operator_name": operator_name.strip(),
        "auth_method": method,
        "csrf_token": raw_csrf,
        "expires_at": expires.isoformat(),
        "auth_configured": True,
        "audit_note": "Authenticated locally via shared operator secret; distinct from Firebase ADC execution principal and synthetic user tokens.",
    }


def logout_operator(request: Request, response: Response, settings: Settings) -> dict:
    validate_origin(request, settings)
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    revoked = False
    if raw_token:
        token_hash = _sha256(raw_token)
        now = utcnow()
        with session_scope() as db:
            row = db.scalars(select(OperatorSessionRow).where(OperatorSessionRow.token_hash == token_hash)).first()
            if row and row.revoked_at is None:
                row.revoked_at = now
                revoked = True
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        path="/",
        httponly=True,
        samesite="strict",
        secure=settings.should_use_secure_cookie(request.url.scheme),
    )
    return {"authenticated": False, "revoked": revoked}


def session_status(request: Request | None, settings: Settings) -> dict:
    if request is None:
        return {
            "authenticated": False,
            "auth_configured": settings.operator_auth_configured,
            "auth_method": settings.operator_auth_method,
            "requires_auth": not settings.is_fixture,
        }
    raw_token = request.cookies.get(SESSION_COOKIE_NAME)
    row = _active_session_from_token(raw_token)
    if row is None:
        return {
            "authenticated": False,
            "auth_configured": settings.operator_auth_configured,
            "auth_method": settings.operator_auth_method,
            "requires_auth": not settings.is_fixture,
            "operator_name": None,
            "expires_at": None,
        }
    return {
        "authenticated": True,
        "session_id": row.id,
        "operator_name": row.operator_name,
        "auth_method": row.auth_method,
        "auth_configured": settings.operator_auth_configured,
        "requires_auth": not settings.is_fixture,
        "csrf_token": _derive_csrf(raw_token, settings, row.id) if raw_token else None,
        "expires_at": row.expires_at.isoformat(),
    }


def require_operator_session(
    request: Request | None,
    settings: Settings,
    *,
    require_csrf: bool = True,
    allow_fixture_local: bool = True,
) -> OperatorContext:
    """Validate application operator authentication for mutations.

    - In Live GCP mode: strictly fails closed if auth is unconfigured, session cookie missing/expired/revoked,
      Origin invalid, or CSRF header does not match server session hash.
    - In Fixture mode: allows offline simulated context unless an explicit invalid session cookie is supplied.
    """
    if request is not None:
        validate_origin(request, settings)

    raw_token = request.cookies.get(SESSION_COOKIE_NAME) if request is not None else None
    if raw_token:
        row = _active_session_from_token(raw_token)
        if row is None:
            raise ServiceError(401, "operator_session_invalid", "Operator session is expired or revoked; sign in again.")
        if require_csrf and request is not None:
            csrf_supplied = request.headers.get(CSRF_HEADER_NAME)
            if not csrf_supplied or not hmac.compare_digest(_sha256(csrf_supplied), row.csrf_token_hash):
                raise ServiceError(403, "csrf_validation_failed", "Missing or invalid X-AegisTwin-CSRF token.")
        return OperatorContext(
            authenticated=True,
            operator_name=row.operator_name,
            auth_method=row.auth_method,
            session_id=row.id,
            is_simulated=settings.is_fixture,
            expires_at=row.expires_at.isoformat(),
        )

    if settings.is_fixture and allow_fixture_local:
        return OperatorContext(
            authenticated=True,
            operator_name="fixture-operator",
            auth_method="fixture_local",
            session_id=None,
            is_simulated=True,
        )

    if not settings.operator_auth_configured:
        raise ServiceError(
            401,
            "operator_auth_unavailable",
            "Live Firebase mutations fail closed until AEGIS_OPERATOR_SECRET (or AEGIS_API_TOKEN) is configured and signed in.",
        )
    raise ServiceError(
        401,
        "operator_session_required",
        "Sign in as an authenticated operator (/api/auth/login) before mutating Live Firebase resources.",
    )


def create_cli_operator_context(settings: Settings, *, operator_name: str, secret: str | None = None) -> OperatorContext:
    """Establish an explicit operator session for non-HTTP CLI tooling (scripts/reset_lab.py)."""
    if settings.is_fixture:
        return OperatorContext(authenticated=True, operator_name=operator_name, auth_method="fixture_local_cli",
                               session_id=None, is_simulated=True)
    configured = settings.effective_operator_secret
    if not configured:
        raise ServiceError(
            401,
            "operator_auth_unavailable",
            "Live Firebase CLI reset fails closed until AEGIS_OPERATOR_SECRET (or AEGIS_API_TOKEN) is configured.",
        )
    if not secret or not hmac.compare_digest(secret.encode("utf-8"), configured.encode("utf-8")):
        raise ServiceError(401, "invalid_credentials", "Valid operator secret is required for Live Firebase CLI reset.")
    session_id = f"opsess-cli-{secrets.token_hex(10)}"
    now = utcnow()
    expires = now + timedelta(seconds=max(60, settings.session_ttl_seconds))
    with session_scope() as db:
        db.add(
            OperatorSessionRow(
                id=session_id,
                token_hash=_sha256(secrets.token_urlsafe(32)),
                csrf_token_hash=_sha256(secrets.token_urlsafe(24)),
                operator_name=operator_name,
                auth_method=f"{settings.operator_auth_method}_cli",
                client_origin="cli://local",
                created_at=now,
                expires_at=expires,
                revoked_at=None,
                last_seen_at=now,
            )
        )
    return OperatorContext(
        authenticated=True,
        operator_name=operator_name,
        auth_method=f"{settings.operator_auth_method}_cli",
        session_id=session_id,
        is_simulated=False,
        expires_at=expires.isoformat(),
    )
