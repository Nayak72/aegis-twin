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
from cachecontrol import CacheControl

from ..config import Settings
from ..core.lab_model import IDENTITY_IDS, LabMap
from ..core.parallel import independent_reads

FIREBASE_SCOPES = [
    "https://www.googleapis.com/auth/cloud-platform",
    "https://www.googleapis.com/auth/firebase",
    "https://www.googleapis.com/auth/identitytoolkit",
    "https://www.googleapis.com/auth/datastore",
]

IDENTITY_TOOLKIT_BASE = "https://identitytoolkit.googleapis.com/v1"
IDENTITY_TOOLKIT_ADMIN_BASE = "https://identitytoolkit.googleapis.com/admin/v2"
FIREBASE_MGMT_BASE = "https://firebase.googleapis.com/v1beta1"
FIRESTORE_BASE = "https://firestore.googleapis.com/v1"
FIREBASERULES_BASE = "https://firebaserules.googleapis.com/v1"
CLOUDBILLING_BASE = "https://cloudbilling.googleapis.com/v1"


class FirebaseAuthError(RuntimeError):
    """Raised when Firebase Auth or operator validation fails."""

    def __init__(self, message: str, *, error_code: str = "FIREBASE_AUTH_ERROR"):
        super().__init__(message)
        self.error_code = error_code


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


_ADMIN_CACHE_LOCK = threading.Lock()
_ADMIN_CREDS_BY_PROJECT: dict[str, Any] = {}
_THREAD_SESSIONS = threading.local()
_OPERATOR_EMAIL_CACHE: dict[str, str] = {}
_VERIFIED_PROJECT_BINDINGS: dict[tuple[str, str], dict[str, Any]] = {}


def admin_credentials(settings: Settings):
    pid = settings.firebase_project_id or ""
    with _ADMIN_CACHE_LOCK:
        creds = _ADMIN_CREDS_BY_PROJECT.get(pid)
        if creds is None:
            creds, _proj = google.auth.default(scopes=FIREBASE_SCOPES)
            if pid and hasattr(creds, "with_quota_project"):
                creds = creds.with_quota_project(pid)
            _ADMIN_CREDS_BY_PROJECT[pid] = creds
    return creds


def admin_session(settings: Settings) -> AuthorizedSession:
    pid = settings.firebase_project_id or ""
    sessions = getattr(_THREAD_SESSIONS, "by_pid", None)
    if sessions is None:
        sessions = {}
        _THREAD_SESSIONS.by_pid = sessions
    sess = sessions.get(pid)
    if sess is None:
        sess = AuthorizedSession(admin_credentials(settings))
        sessions[pid] = sess
    return sess


def user_http_session() -> requests.Session:
    """Reuse connections only. User credentials always belong to one request."""
    session = getattr(_THREAD_SESSIONS, "user_http", None)
    if session is None:
        session = requests.Session()
        _THREAD_SESSIONS.user_http = session
    session.cookies.clear()
    return session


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
        with _ADMIN_CACHE_LOCK:
            cached = _OPERATOR_EMAIL_CACHE.get(tok[:24])
        if cached:
            return cached
        try:
            resp = requests.get(
                "https://www.googleapis.com/oauth2/v3/tokeninfo",
                params={"access_token": tok},
                timeout=6,
            )
            if resp.ok:
                email = resp.json().get("email")
                if email:
                    with _ADMIN_CACHE_LOCK:
                        _OPERATOR_EMAIL_CACHE[tok[:24]] = str(email)
                    return str(email)
        except Exception:  # noqa: BLE001
            pass
    return ""


def _verify_project_bindings(sess: AuthorizedSession, pid: str, api_key: str) -> tuple[bool, str, dict[str, Any]]:
    """Validate Identity Toolkit (Firebase Auth) availability and Web API key ownership for `pid`."""
    cache_key = (pid, api_key[:16])
    with _ADMIN_CACHE_LOCK:
        cached = _VERIFIED_PROJECT_BINDINGS.get(cache_key)
    if cached is not None:
        return True, "", cached

    auth_cfg_resp = sess.get(f"{IDENTITY_TOOLKIT_ADMIN_BASE}/projects/{pid}/config", timeout=10)
    if auth_cfg_resp.status_code != 200:
        return False, f"Firebase Authentication is not initialized or inaccessible on '{pid}' (HTTP {auth_cfg_resp.status_code}).", {}

    apps_resp = sess.get(f"{FIREBASE_MGMT_BASE}/projects/{pid}/webApps", timeout=10)
    if apps_resp.status_code != 200:
        return False, f"Could not verify registered Firebase Web Apps on '{pid}' (HTTP {apps_resp.status_code}).", {}
    apps = apps_resp.json().get("apps") or []
    matched_app: str | None = None
    for app in apps:
        app_name = app.get("name")
        if not app_name:
            continue
        cfg_resp = sess.get(f"{FIREBASE_MGMT_BASE}/{app_name}/config", timeout=10)
        if cfg_resp.status_code == 200 and str(cfg_resp.json().get("apiKey") or "") == api_key:
            matched_app = str(app.get("appId") or app_name)
            break
    if apps and matched_app is None:
        return False, f"Configured FIREBASE_WEB_API_KEY does not match any registered Web App on project '{pid}'.", {}

    info = {"auth_enabled": True, "matched_web_app": matched_app or "unregistered"}
    with _ADMIN_CACHE_LOCK:
        _VERIFIED_PROJECT_BINDINGS[cache_key] = info
    return True, "", info


def validate_operator(settings: Settings, lab: LabMap) -> dict[str, Any]:
    """Verify ADC access, Auth & Web API key binding, Firestore Standard tier, and Spark billing status."""
    pid = settings.firebase_project_id
    if not pid:
        return {"status": "FAIL", "detail": "FIREBASE_PROJECT_ID is not configured."}
    if not settings.firebase_web_api_key:
        return {"status": "FAIL", "detail": "FIREBASE_WEB_API_KEY is not configured."}

    try:
        sess = admin_session(settings)
        proj_resp = sess.get(f"{FIREBASE_MGMT_BASE}/projects/{pid}", timeout=10)
    except Exception as exc:  # noqa: BLE001
        return {"status": "FAIL", "detail": f"Cannot reach Firebase Management API via ADC (expired or missing credentials?): {type(exc).__name__}"}

    if proj_resp.status_code == 401:
        return {"status": "FAIL", "detail": "Google ADC credentials rejected (HTTP 401); re-run `gcloud auth application-default login`."}
    if proj_resp.status_code != 200:
        return {
            "status": "FAIL",
            "detail": f"Firebase project '{pid}' lookup failed (HTTP {proj_resp.status_code}). Check ADC permissions.",
        }
    proj_data = proj_resp.json()
    actual_number = str(proj_data.get("projectNumber") or "")
    if settings.firebase_project_number and actual_number and actual_number != settings.firebase_project_number:
        return {
            "status": "FAIL",
            "detail": f"Project number mismatch: expected {settings.firebase_project_number}, got {actual_number}.",
        }

    # Only overlap independent read-only checks after verifying the project.
    db_id = settings.firestore_database or "(default)"

    def billing_info():
        try:
            return admin_session(settings).get(f"{CLOUDBILLING_BASE}/projects/{pid}/billingInfo", timeout=6)
        except Exception as exc:  # Preserve the three-state billing policy below.
            return exc

    binding, db_resp, billing = independent_reads([
        lambda: _verify_project_bindings(admin_session(settings), pid, settings.firebase_web_api_key),
        lambda: admin_session(settings).get(f"{FIRESTORE_BASE}/projects/{pid}/databases/{db_id}", timeout=10),
        billing_info,
    ])
    bind_ok, bind_err, bind_info = binding
    if not bind_ok:
        return {"status": "FAIL", "detail": bind_err}

    # Check Firestore database edition / freeTier
    if db_resp.status_code != 200:
        return {
            "status": "FAIL",
            "detail": f"Firestore database '{db_id}' unavailable (HTTP {db_resp.status_code}).",
        }
    db_data = db_resp.json()
    if not db_data.get("locationId"):
        return {"status": "FAIL", "detail": "Firestore database location could not be verified from the Firebase API."}
    free_tier = db_data.get("freeTier")
    edition = db_data.get("databaseEdition") or "STANDARD"

    # Explicit three-state billing evaluation: disabled | enabled | unknown
    billing_status = "unknown"
    billing_enabled: bool | None = None
    billing_detail = ""
    try:
        if isinstance(billing, Exception):
            raise billing
        b_resp = billing
        if b_resp.status_code == 200:
            is_enabled = bool(b_resp.json().get("billingEnabled", False))
            billing_enabled = is_enabled
            billing_status = "enabled" if is_enabled else "disabled"
            billing_detail = "Cloud Billing API confirmed billingEnabled=false" if not is_enabled else "Cloud Billing API confirmed billingEnabled=true"
        elif b_resp.status_code in (403, 404):
            billing_detail = f"Cloud Billing API returned HTTP {b_resp.status_code}; billing status cannot be proven from Billing API alone"
        else:
            billing_detail = f"Cloud Billing API returned HTTP {b_resp.status_code}"
    except Exception as exc:  # noqa: BLE001
        billing_detail = f"Cloud Billing API check error: {type(exc).__name__}"

    if billing_status == "enabled":
        return {
            "status": "FAIL",
            "billing_status": "enabled",
            "billing_enabled": True,
            "detail": f"Project '{pid}' unexpectedly reports billingEnabled=true; Spark free-tier policy requires billing disabled.",
        }

    if billing_status == "unknown":
        if settings.spark_billing_confirmed:
            billing_detail += "; operator console confirmation recorded (FIREBASE_SPARK_BILLING_CONFIRMED=true)"
        elif free_tier is True:
            billing_detail += "; Firestore reports freeTier=true (Spark-compatible), set FIREBASE_SPARK_BILLING_CONFIRMED=true after verifying in Firebase Console"
        else:
            return {
                "status": "FAIL",
                "billing_status": "unknown",
                "billing_enabled": None,
                "detail": (
                    f"Cannot verify Spark plan for '{pid}': {billing_detail} and Firestore freeTier={free_tier!r}. "
                    "Confirm Spark plan in Firebase Console and set FIREBASE_SPARK_BILLING_CONFIRMED=true."
                ),
            }

    principal = _operator_principal(sess.credentials)
    if not principal:
        return {"status": "FAIL", "detail": "Unable to verify the effective ADC principal. Check the current application-default credentials and token identity."}
    return {
        "status": "PASS",
        "detail": (
            f"Firebase Spark project {pid} verified (Firestore {edition}, freeTier={free_tier}, "
            f"billing_status={billing_status}: {billing_detail})."
        ),
        "principal": principal,
        "project_id": pid,
        "project_number": actual_number or settings.firebase_project_number,
        "location": db_data["locationId"],
        "database_edition": edition,
        "free_tier": bool(free_tier) if free_tier is not None else False,
        "billing_status": billing_status,
        "billing_enabled": billing_enabled,
        "billing_detail": billing_detail,
        "auth_enabled": bool(bind_info.get("auth_enabled")),
        "matched_web_app": bind_info.get("matched_web_app"),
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


def verify_synthetic_password(settings: Settings, email: str, password: str) -> bool:
    """Return True if `email` + `password` authenticate cleanly against Identity Toolkit (ignoring disabled check separately)."""
    api_key = settings.firebase_web_api_key
    if not api_key or not email or not password:
        return False
    resp = user_http_session().post(
        f"{IDENTITY_TOOLKIT_BASE}/accounts:signInWithPassword",
        params={"key": api_key},
        json={"email": email, "password": password, "returnSecureToken": False},
        timeout=10,
    )
    if resp.status_code == 200:
        return True
    try:
        err = str(resp.json().get("error", {}).get("message") or "")
    except Exception:  # noqa: BLE001
        err = ""
    if "API_KEY_INVALID" in err or "INVALID_API_KEY" in err:
        raise FirebaseAuthError("Configured FIREBASE_WEB_API_KEY is invalid.", error_code="INVALID_API_KEY")
    # USER_DISABLED means the password verified, the account is just disabled
    return "USER_DISABLED" in err


def ensure_synthetic_user(
    settings: Settings,
    *,
    email: str,
    password: str,
    display_name: str,
    custom_claims: dict[str, Any],
    disabled: bool = False,
    expected_lab_uid: str | None = None,
) -> dict[str, Any]:
    """Idempotently provision or reconcile a designated synthetic Firebase Auth user without hijacking unrelated users."""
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
        upd = sess.post(
            f"{base_url}/accounts:update",
            json={"localId": uid, "customAttributes": json.dumps(custom_claims)},
            timeout=12,
        )
        if upd.status_code != 200:
            raise FirebaseAuthError(f"Failed setting claims for synthetic user {email}: HTTP {upd.status_code}")
        return {"uid": uid, "email": email.lower(), "disabled": disabled, "custom_claims": dict(custom_claims), "password_updated": True}

    uid = existing["uid"]
    claims = existing.get("custom_claims") or {}
    owns_lab = bool(claims.get("aegistwin_lab")) or (expected_lab_uid is not None and expected_lab_uid == uid)
    if not owns_lab:
        raise FirebaseAuthError(
            f"Refusing to adopt pre-existing Firebase user {email} (uid={uid}) without aegistwin_lab ownership.",
            error_code="UNOWNED_USER_CONFLICT",
        )

    patch: dict[str, Any] = {"localId": uid}
    needs_update = False
    if existing.get("display_name") != display_name:
        patch["displayName"] = display_name
        needs_update = True
    if not existing.get("email_verified", False):
        patch["emailVerified"] = True
        needs_update = True
    if bool(existing.get("disabled", False)) != bool(disabled):
        patch["disableUser"] = bool(disabled)
        needs_update = True
    if claims != custom_claims:
        patch["customAttributes"] = json.dumps(custom_claims)
        needs_update = True

    password_updated = False
    if not verify_synthetic_password(settings, email, password):
        patch["password"] = password
        needs_update = True
        password_updated = True

    if needs_update:
        upd = sess.post(f"{base_url}/accounts:update", json=patch, timeout=12)
        if upd.status_code != 200:
            raise FirebaseAuthError(f"Failed updating synthetic Firebase user {email}: HTTP {upd.status_code}")

    return {"uid": uid, "email": email.lower(), "disabled": disabled, "custom_claims": dict(custom_claims), "password_updated": password_updated}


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

    resp = user_http_session().post(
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
        code = "FIREBASE_SIGN_IN_FAILED"
        if "API_KEY_INVALID" in err_msg or "INVALID_API_KEY" in err_msg:
            code = "INVALID_API_KEY"
        elif "USER_DISABLED" in err_msg:
            code = "USER_DISABLED"
        elif "INVALID_LOGIN_CREDENTIALS" in err_msg or "INVALID_PASSWORD" in err_msg or "EMAIL_NOT_FOUND" in err_msg:
            code = "INVALID_CREDENTIALS"
        elif "TOO_MANY_ATTEMPTS" in err_msg:
            code = "THROTTLED"
        raise FirebaseAuthError(err_msg, error_code=code)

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
        "expires_at": datetime.fromtimestamp(int(claims["exp"]), tz=timezone.utc) if claims.get("exp") else now + timedelta(seconds=expires_in),
        "auth_time": auth_time,
        "claims": claims,
    }


class _BoundedCertRequest(GoogleAuthRequest):
    def __call__(self, *args, **kwargs):
        kwargs.setdefault("timeout", 8)
        return super().__call__(*args, **kwargs)


_TOKEN_CERT_LOCK = threading.Lock()
_TOKEN_CERT_REQUEST = _BoundedCertRequest(session=CacheControl(requests.Session()))


def verify_firebase_id_token(id_token: str, project_id: str) -> dict[str, Any]:
    """Cryptographically verify a Firebase user ID token against Google securetoken x509 certs."""
    if not id_token or not project_id:
        raise FirebaseAuthError("Missing Firebase ID token or project_id")
    try:
        with _TOKEN_CERT_LOCK:
            # Allow small NTP clock skew when verifying freshly minted Firebase ID tokens locally.
            claims = google_id_token.verify_firebase_token(
                id_token,
                _TOKEN_CERT_REQUEST,
                audience=project_id,
                clock_skew_in_seconds=10,
            )
    except Exception as exc:  # noqa: BLE001
        raise FirebaseAuthError(f"Invalid Firebase ID token: {type(exc).__name__}") from exc
    if not claims or not claims.get("sub"):
        raise FirebaseAuthError("Verified Firebase ID token missing subject UID")
    return dict(claims)
