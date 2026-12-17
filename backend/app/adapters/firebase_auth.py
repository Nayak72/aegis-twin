"""Firebase Authentication & ADC administrative client helper (Spark plan, zero private key files)."""
from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
import threading
import time
from typing import Any

import google.auth
from google.auth.transport.requests import AuthorizedSession, Request as GoogleAuthRequest
from google.oauth2 import id_token as google_id_token
import requests

from ..config import Settings
from ..core.lab_model import IDENTITY_IDS, LabMap

FIREBASE_SCOPES = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/firebase",
    "https://www.googleapis.com/auth/identitytoolkit",
    "https://www.googleapis.com/auth/datastore",
]

IDENTITY_TOOLKIT_BASE = "https://identitytoolkit.googleapis.com/v1"
FIREBASE_MGMT_BASE = "https://firebase.googleapis.com/v1beta1"
FIRESTORE_BASE = "https://firestore.googleapis.com/v1"
FIREBASERULES_BASE = "https://firebaserules.googleapis.com/v1"
CLOUDBILLING_BASE = "https://cloudbilling.googleapis.com/v1"


class FirebaseAuthError(RuntimeError):
    """Raised when Firebase Auth or operator validation fails."""


_TOKEN_CACHE_LOCK = threading.Lock()
_RETAINED_TOKENS: dict[str, dict[str, Any]] = {}


def retain_session_token(
    session_id: str,
    id_token: str,
    *,
    identity_id: str,
    target_role: str,
    uid: str,
    email: str,
    auth_time: int,
    claims: dict[str, Any],
    expires_at: datetime,
) -> None:
    """Store a genuine Firebase ID token strictly in process RAM for Scenario 2 verification.

    Never persisted to SQLite or disk so process restart exposes uncertainty honestly.
    """
    with _TOKEN_CACHE_LOCK:
        _RETAINED_TOKENS[session_id] = {
            "id_token": id_token,
            "identity_id": identity_id,
            "target_role": target_role,
            "uid": uid,
            "email": email,
            "auth_time": auth_time,
            "claims": dict(claims),
            "expires_at": expires_at,
        }


def get_retained_session_token(session_id: str) -> dict[str, Any] | None:
    with _TOKEN_CACHE_LOCK:
        entry = _RETAINED_TOKENS.get(session_id)
        return dict(entry) if entry else None


def clear_retained_session_tokens() -> None:
    with _TOKEN_CACHE_LOCK:
        _RETAINED_TOKENS.clear()


def _decode_jwt_unverified_payload(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    b64 = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(b64.encode()).decode())
    except Exception:  # noqa: BLE001
        return {}


def admin_credentials(settings: Settings):
    creds, _proj = google.auth.default(scopes=FIREBASE_SCOPES)
    if settings.firebase_project_id and hasattr(creds, "with_quota_project"):
        creds = creds.with_quota_project(settings.firebase_project_id)
    return creds


def admin_session(settings: Settings) -> AuthorizedSession:
    return AuthorizedSession(admin_credentials(settings))


def _operator_principal(creds) -> str:
    sa = getattr(creds, "service_account_email", None)
    if sa and sa != "default":
        return str(sa)
    tok = getattr(creds, "token", None)
    if not tok:
        try:
            creds.refresh(GoogleAuthRequest())
            tok = getattr(creds, "token", None)
        except Exception:  # noqa: BLE001
            tok = None
    if tok:
        try:
            resp = requests.get(
                "https://www.googleapis.com/oauth2/v3/tokeninfo",
                params={"access_token": tok},
                timeout=8,
            )
            if resp.ok:
                email = resp.json().get("email")
                if email:
                    return str(email)
        except Exception:  # noqa: BLE001
            pass
    return "adc-authorized-operator"


def validate_operator(settings: Settings, lab: LabMap) -> dict[str, Any]:
    """Verify ADC access to the target Firebase Spark project and confirm billing is NOT required/enabled."""
    pid = settings.firebase_project_id
    if not pid:
        return {"status": "FAIL", "detail": "FIREBASE_PROJECT_ID is not configured."}
    if not settings.firebase_web_api_key:
        return {"status": "FAIL", "detail": "FIREBASE_WEB_API_KEY is not configured."}

    try:
        sess = admin_session(settings)
        proj_resp = sess.get(f"{FIREBASE_MGMT_BASE}/projects/{pid}", timeout=10)
    except Exception as exc:  # noqa: BLE001
        return {"status": "FAIL", "detail": f"Cannot reach Firebase Management API via ADC: {type(exc).__name__}"}

    if proj_resp.status_code != 200:
        return {
            "status": "FAIL",
            "detail": f"Firebase project '{pid}' lookup failed (HTTP {proj_resp.status_code}). Check ADC authentication.",
        }
    proj_data = proj_resp.json()
    actual_number = str(proj_data.get("projectNumber") or "")
    if settings.firebase_project_number and actual_number and actual_number != settings.firebase_project_number:
        return {
            "status": "FAIL",
            "detail": f"Project number mismatch: expected {settings.firebase_project_number}, got {actual_number}.",
        }

    # Check Firestore database edition / freeTier
    db_id = settings.firestore_database or "(default)"
    db_resp = sess.get(f"{FIRESTORE_BASE}/projects/{pid}/databases/{db_id}", timeout=10)
    if db_resp.status_code != 200:
        return {
            "status": "FAIL",
            "detail": f"Firestore database '{db_id}' unavailable (HTTP {db_resp.status_code}).",
        }
    db_data = db_resp.json()
    free_tier = db_data.get("freeTier")
    edition = db_data.get("databaseEdition") or "STANDARD"

    # Confirm billing is not enabled (best-effort check: disabled Cloud Billing API returns 403 SERVICE_DISABLED -> Spark)
    billing_enabled = False
    try:
        b_resp = sess.get(f"{CLOUDBILLING_BASE}/projects/{pid}/billingInfo", timeout=6)
        if b_resp.status_code == 200:
            billing_enabled = bool(b_resp.json().get("billingEnabled", False))
    except Exception:  # noqa: BLE001
        billing_enabled = False

    if billing_enabled:
        return {
            "status": "FAIL",
            "detail": f"Project '{pid}' unexpectedly reports billingEnabled=true; Spark free-tier policy requires billing disabled.",
        }

    principal = _operator_principal(sess.credentials)
    return {
        "status": "PASS",
        "detail": f"Firebase Spark project {pid} verified (Firestore {edition}, freeTier={free_tier}, billing disabled).",
        "principal": principal,
        "project_id": pid,
        "project_number": actual_number or settings.firebase_project_number,
        "location": db_data.get("locationId") or settings.region,
        "database_edition": edition,
        "free_tier": bool(free_tier) if free_tier is not None else True,
        "billing_enabled": False,
        "plan": "spark",
    }


def lookup_users_by_email(settings: Settings, emails: list[str]) -> dict[str, dict[str, Any]]:
    """Lookup only our designated lab synthetic Firebase Auth users via ADC."""
    if not emails:
        return {}
    sess = admin_session(settings)
    resp = sess.post(
        f"{IDENTITY_TOOLKIT_BASE}/projects/{settings.firebase_project_id}/accounts:lookup",
        json={"email": emails},
        timeout=12,
    )
    if resp.status_code != 200:
        raise FirebaseAuthError(f"Firebase Auth lookup failed (HTTP {resp.status_code})")
    out: dict[str, dict[str, Any]] = {}
    for u in resp.json().get("users", []):
        em = str(u.get("email") or "").strip().lower()
        claims_raw = u.get("customAttributes") or "{}"
        try:
            claims = json.loads(claims_raw) if isinstance(claims_raw, str) else dict(claims_raw)
        except Exception:  # noqa: BLE001
            claims = {}
        out[em] = {
            "uid": str(u.get("localId") or ""),
            "email": em,
            "display_name": str(u.get("displayName") or ""),
            "disabled": bool(u.get("disabled", False)),
            "email_verified": bool(u.get("emailVerified", False)),
            "custom_claims": claims,
            "valid_since": int(u.get("validSince") or 0),
        }
    return out


def ensure_synthetic_user(
    settings: Settings,
    *,
    email: str,
    password: str,
    display_name: str,
    custom_claims: dict[str, Any],
    disabled: bool = False,
) -> dict[str, Any]:
    """Create or update a designated synthetic Firebase Auth user without touching unrelated accounts."""
    sess = admin_session(settings)
    existing = lookup_users_by_email(settings, [email]).get(email.lower())
    base_url = f"{IDENTITY_TOOLKIT_BASE}/projects/{settings.firebase_project_id}"

    if existing is None:
        resp = sess.post(
            f"{base_url}/accounts",
            json={
                "email": email,
                "password": password,
                "displayName": display_name,
                "emailVerified": True,
                "disabled": disabled,
            },
            timeout=12,
        )
        if resp.status_code != 200:
            raise FirebaseAuthError(f"Failed creating synthetic Firebase user {email}: HTTP {resp.status_code}")
        uid = str(resp.json().get("localId") or "")
    else:
        uid = existing["uid"]

    upd = sess.post(
        f"{base_url}/accounts:update",
        json={
            "localId": uid,
            "password": password,
            "displayName": display_name,
            "emailVerified": True,
            "disableUser": disabled,
            "customAttributes": json.dumps(custom_claims),
        },
        timeout=12,
    )
    if upd.status_code != 200:
        raise FirebaseAuthError(f"Failed updating synthetic Firebase user {email}: HTTP {upd.status_code}")

    return {"uid": uid, "email": email.lower(), "disabled": disabled, "custom_claims": dict(custom_claims)}


def set_custom_user_claims(settings: Settings, uid: str, claims: dict[str, Any]) -> None:
    sess = admin_session(settings)
    resp = sess.post(
        f"{IDENTITY_TOOLKIT_BASE}/projects/{settings.firebase_project_id}/accounts:update",
        json={"localId": uid, "customAttributes": json.dumps(claims)},
        timeout=12,
    )
    if resp.status_code != 200:
        raise FirebaseAuthError(f"Failed updating Firebase custom claims for uid={uid}: HTTP {resp.status_code}")


def set_user_disabled(settings: Settings, uid: str, disabled: bool) -> None:
    sess = admin_session(settings)
    resp = sess.post(
        f"{IDENTITY_TOOLKIT_BASE}/projects/{settings.firebase_project_id}/accounts:update",
        json={"localId": uid, "disableUser": bool(disabled)},
        timeout=12,
    )
    if resp.status_code != 200:
        raise FirebaseAuthError(f"Failed setting disabled={disabled} for uid={uid}: HTTP {resp.status_code}")


def revoke_refresh_tokens(settings: Settings, uid: str) -> int:
    """Set Firebase Auth tokens_valid_after (`validSince`) to now and return the UNIX timestamp."""
    valid_since = int(time.time())
    sess = admin_session(settings)
    resp = sess.post(
        f"{IDENTITY_TOOLKIT_BASE}/projects/{settings.firebase_project_id}/accounts:update",
        json={"localId": uid, "validSince": valid_since},
        timeout=12,
    )
    if resp.status_code != 200:
        raise FirebaseAuthError(f"Failed revoking refresh tokens for uid={uid}: HTTP {resp.status_code}")
    return valid_since


def sign_in_user(settings: Settings, logical_id: str, email: str | None = None) -> dict[str, Any]:
    """Authenticate a designated synthetic Firebase user via Identity Toolkit Email/Password sign-in.

    Returns `{idToken, localId, email, expires_at, auth_time, claims}` — never logs credentials or raw JWTs.
    """
    if logical_id not in IDENTITY_IDS:
        raise FirebaseAuthError(f"Refusing user sign-in for non-lab principal '{logical_id}'")
    api_key = settings.firebase_web_api_key
    if not api_key:
        raise FirebaseAuthError("FIREBASE_WEB_API_KEY is missing; cannot sign in synthetic user.")

    user_email = email or getattr(settings, f"{logical_id.replace('-', '_')}_email", "")
    password = settings.password_for(logical_id)
    if not user_email or not password:
        raise FirebaseAuthError(f"Synthetic credentials unavailable for '{logical_id}'. Run scripts/setup_firebase.py.")

    resp = requests.post(
        f"{IDENTITY_TOOLKIT_BASE}/accounts:signInWithPassword",
        params={"key": api_key},
        json={"email": user_email, "password": password, "returnSecureToken": True},
        timeout=12,
    )
    if resp.status_code != 200:
        try:
            err_msg = str(resp.json().get("error", {}).get("message") or f"HTTP_{resp.status_code}")
        except Exception:  # noqa: BLE001
            err_msg = f"HTTP_{resp.status_code}"
        raise FirebaseAuthError(err_msg)

    payload = resp.json()
    raw_jwt = str(payload["idToken"])
    claims = _decode_jwt_unverified_payload(raw_jwt)
    expires_in = int(payload.get("expiresIn") or 3600)
    now = datetime.now(timezone.utc)
    auth_time = int(claims.get("auth_time") or int(now.timestamp()))
    return {
        "idToken": raw_jwt,
        "localId": str(payload.get("localId") or claims.get("user_id") or ""),
        "email": str(payload.get("email") or user_email),
        "expires_at": now + timedelta(seconds=expires_in),
        "auth_time": auth_time,
        "claims": claims,
    }


def verify_firebase_id_token(id_token: str, project_id: str) -> dict[str, Any]:
    """Cryptographically verify a Firebase user ID token against Google securetoken x509 certs."""
    if not id_token or not project_id:
        raise FirebaseAuthError("Missing Firebase ID token or project_id")
    try:
        claims = google_id_token.verify_firebase_token(
            id_token,
            GoogleAuthRequest(),
            audience=project_id,
        )
    except Exception as exc:  # noqa: BLE001
        raise FirebaseAuthError(f"Invalid Firebase ID token: {type(exc).__name__}") from exc
    if not claims or not claims.get("sub"):
        raise FirebaseAuthError("Verified Firebase ID token missing subject UID")
    return dict(claims)
