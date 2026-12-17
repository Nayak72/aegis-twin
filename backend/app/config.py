"""Application configuration loaded from environment variables / .env."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "data"
_PROJECT_ID_RE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")


class ConfigError(ValueError):
    """Raised when configuration is invalid for the selected mode."""


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _path(value: str | None, default: str) -> Path:
    p = Path(value or default)
    return p if p.is_absolute() else (REPO_ROOT / p).resolve()


# Logical lab id -> environment variable holding the Firebase Spark identity / resource identifier.
FIREBASE_RESOURCE_VARS = {
    "controller": "FIREBASE_CONTROLLER_EMAIL",
    "reports": "FIREBASE_REPORTS_EMAIL",
    "document": "FIREBASE_DOCUMENT_EMAIL",
    "analytics": "FIREBASE_ANALYTICS_EMAIL",
    "document-caller": "FIREBASE_DOCUMENT_CALLER_EMAIL",
    "firestore-db": "FIREBASE_FIRESTORE_DATABASE",
    "document-service-url": "LOCAL_DOCUMENT_SERVICE_URL",
}

REQUIRED_FIREBASE_VARS = (
    "FIREBASE_CONTROLLER_EMAIL",
    "FIREBASE_REPORTS_EMAIL",
    "FIREBASE_DOCUMENT_EMAIL",
    "FIREBASE_ANALYTICS_EMAIL",
    "FIREBASE_DOCUMENT_CALLER_EMAIL",
    "LOCAL_DOCUMENT_SERVICE_URL",
)


@dataclass
class Settings:
    app_name: str = "AegisTwin"
    mode: str = "fixture"
    provider: str = "firebase"
    firebase_project_id: str = ""
    firebase_project_number: str = ""
    firebase_web_api_key: str = ""
    firebase_auth_domain: str = ""
    firestore_database: str = "(default)"
    local_document_service_url: str = "http://127.0.0.1:8000/document-service"
    document_service_timeout_seconds: float = 75.0
    firebase_names: dict[str, str] = field(default_factory=dict)

    controller_email: str = "aegistwin-controller@aegistwin.local"
    reports_email: str = "aegistwin-reports@aegistwin.local"
    document_email: str = "aegistwin-document@aegistwin.local"
    analytics_email: str = "aegistwin-analytics@aegistwin.local"
    document_caller_email: str = "aegistwin-document-caller@aegistwin.local"
    synthetic_user_password: str = ""
    synthetic_user_passwords: dict[str, str] = field(default_factory=dict)

    dry_run: bool = True
    require_approval: bool = True
    approval_ttl_seconds: int = 900
    authorization_wait_timeout_seconds: int = 900
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    database_url: str = "sqlite:///./aegistwin_fixture_firebase.db"
    frontend_url: str = "http://localhost:5173"
    legacy_incident_workflow: bool = field(
        default_factory=lambda: os.environ.get("AEGIS_LEGACY_INCIDENT_WORKFLOW", "").lower() in ("1", "true", "yes")
    )
    api_token: str = ""
    operator_secret: str = ""
    session_ttl_seconds: int = 3600
    cookie_secure: bool | None = None
    authorized_operator_principals: list[str] = field(default_factory=list)
    legacy_database_path: Path | None = None

    event_poll_enabled: bool = True
    audit_log_poll_seconds: int = 60
    correlation_window_seconds: int = 60
    abnormal_request_threshold: int = 10
    incident_merge_window_seconds: int = 900
    live_evidence_timeout_seconds: int = 120
    live_evidence_poll_seconds: int = 2
    drift_check_enabled: bool = True
    expected_source_cidrs: list[str] = field(default_factory=list)

    # Conservative Spark-plan operational limits (application-enforced in SQLite).
    max_runs_per_day: int = 10
    max_probe_calls_per_run: int = 25
    max_firestore_ops_per_day: int = 1000
    max_synthetic_dataset_mb: int = 5
    spark_billing_confirmed: bool = False

    fixture_dir: Path = DATA_DIR / "fixtures"
    snapshot_dir: Path = REPO_ROOT / "snapshots"
    report_dir: Path = REPO_ROOT / "reports"
    runtime_dir: Path = DATA_DIR / "runtime"
    verification_retries: int = 5
    verification_backoff_seconds: float = 1.5

    @property
    def is_fixture(self) -> bool:
        return self.mode == "fixture"

    @property
    def region(self) -> str:
        return "local-spark" if self.is_fixture else "us-central1"

    @property
    def project_id(self) -> str:
        if self.is_fixture:
            return self.firebase_project_id or "aegistwin-firebase-fixture"
        return self.firebase_project_id

    @property
    def mode_label(self) -> str:
        return "Fixture" if self.mode == "fixture" else "Live Firebase"

    @property
    def environment_id(self) -> str:
        if self.mode == "fixture":
            return "fixture:local"
        return f"firebase:{self.firebase_project_id}"

    @property
    def effective_operator_secret(self) -> str:
        return self.operator_secret or self.api_token

    @property
    def operator_auth_method(self) -> str:
        if self.operator_secret:
            return "shared_operator_secret"
        if self.api_token:
            return "shared_api_token_secret"
        return "unconfigured"

    @property
    def operator_auth_configured(self) -> bool:
        return bool(self.effective_operator_secret)

    def password_for(self, logical_id: str) -> str:
        return self.synthetic_user_passwords.get(logical_id) or self.synthetic_user_password

    def should_use_secure_cookie(self, request_scheme: str | None = None) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        if request_scheme == "https" or self.frontend_url.lower().startswith("https://"):
            return True
        return False

    def validate(self) -> None:
        if self.mode not in {"fixture", "firebase"}:
            raise ConfigError(f"AEGIS_MODE must be 'fixture' or 'firebase', got {self.mode!r}")
        if self.live_evidence_timeout_seconds <= 0 or self.live_evidence_poll_seconds <= 0:
            raise ConfigError("LIVE_EVIDENCE_TIMEOUT_SECONDS and LIVE_EVIDENCE_POLL_SECONDS must be positive")
        if self.authorization_wait_timeout_seconds <= 0:
            raise ConfigError("AUTHORIZATION_WAIT_TIMEOUT_SECONDS must be positive")
        if self.audit_log_poll_seconds <= 0:
            raise ConfigError("AUDIT_LOG_POLL_SECONDS must be positive")
        if (
            self.max_runs_per_day <= 0
            or self.max_probe_calls_per_run <= 0
            or self.max_firestore_ops_per_day <= 0
            or self.max_synthetic_dataset_mb <= 0
        ):
            raise ConfigError("Spark operational limits must be positive")
        if self.mode == "firebase":
            missing: list[str] = []
            if not self.firebase_project_id or not _PROJECT_ID_RE.match(self.firebase_project_id):
                missing.append("FIREBASE_PROJECT_ID (valid Firebase project ID)")
            if not self.firebase_web_api_key:
                missing.append("FIREBASE_WEB_API_KEY")
            if self.firebase_project_number and not self.firebase_project_number.isdigit():
                missing.append("FIREBASE_PROJECT_NUMBER (numeric project number)")
            for var in REQUIRED_FIREBASE_VARS:
                val = self.firebase_names.get(_var_to_logical(var)) or ""
                if not val:
                    missing.append(var)
            for logical in ("controller", "reports", "document", "analytics", "document-caller"):
                email = self.firebase_names.get(logical, "")
                if email and "@" not in email:
                    missing.append(f"{FIREBASE_RESOURCE_VARS[logical]} ({email!r} must be an email)")
            if self.local_document_service_url and not (
                self.local_document_service_url.startswith("http://127.0.0.1")
                or self.local_document_service_url.startswith("http://localhost")
            ):
                missing.append("LOCAL_DOCUMENT_SERVICE_URL (must target local http://127.0.0.1 or http://localhost)")
            if missing:
                raise ConfigError("Live Firebase mode configuration incomplete: " + ", ".join(missing))

    def public_dict(self) -> dict:
        return {
            "provider": self.provider,
            "mode": self.mode,
            "mode_label": self.mode_label,
            "environment_id": self.environment_id,
            "project_id": self.firebase_project_id if not self.is_fixture else "aegistwin-fixture-lab",
            "project_number": self.firebase_project_number if not self.is_fixture else "000000000000",
            "plan": "spark",
            "billing_required": False,
            "local_document_service_url": self.local_document_service_url,
            "dry_run": self.dry_run,
            "dry_run_blocked": self.mode == "firebase" and self.dry_run,
            "require_approval": self.require_approval,
            "project_configured": bool(self.firebase_project_id and self.firebase_web_api_key),
            "operator_auth_configured": self.operator_auth_configured,
            "event_poll_enabled": self.event_poll_enabled,
            "correlation_window_seconds": self.correlation_window_seconds,
            "abnormal_request_threshold": self.abnormal_request_threshold,
            "authorization_wait_timeout_seconds": self.authorization_wait_timeout_seconds,
            "spark_limits": {
                "max_runs_per_day": self.max_runs_per_day,
                "max_probe_calls_per_run": self.max_probe_calls_per_run,
                "max_firestore_ops_per_day": self.max_firestore_ops_per_day,
                "max_synthetic_dataset_mb": self.max_synthetic_dataset_mb,
                "billing_enabled_required": False,
            },
        }


def _var_to_logical(var: str) -> str:
    for logical, env_var in FIREBASE_RESOURCE_VARS.items():
        if env_var == var:
            return logical
    return var


def resolve_database_url(raw_db_url: str, mode: str) -> str:
    raw = (raw_db_url or "").strip()
    if not raw or raw in {
        "sqlite:///./aegistwin.db",
        "sqlite:///./aegistwin_fixture.db",
        "sqlite:///./aegistwin_aws.db",
        "sqlite:///./aegistwin_gcp.db",
        "sqlite:///./aegistwin_fixture_gcp.db",
    }:
        db_name = "aegistwin_fixture_firebase.db" if mode == "fixture" else "aegistwin_live_firebase.db"
        db_url = f"sqlite:///./{db_name}"
    else:
        db_url = raw
    if db_url.startswith("sqlite:///./"):
        db_url = "sqlite:///" + str((REPO_ROOT / "backend" / db_url[len("sqlite:///./"):]).resolve()).replace("\\", "/")
    return db_url


def _resolve_alias(env_get, primary: str, alias: str, default: str = "") -> str:
    p_val = (env_get(primary) or "").strip()
    a_val = (env_get(alias) or "").strip()
    if p_val and a_val and p_val != a_val:
        raise ConfigError(
            f"Conflicting configuration values for {primary} and alias {alias}; set only one or matching values."
        )
    return p_val or a_val or default


def load_settings(env_file: Path | None = None) -> Settings:
    load_dotenv(env_file or REPO_ROOT / ".env", override=False)
    e = os.environ.get
    mode = (e("AEGIS_MODE", "fixture") or "fixture").strip().lower()
    db_url = resolve_database_url(e("DATABASE_URL", "") or "", mode)

    raw_cookie_sec = e("AEGIS_COOKIE_SECURE")
    cookie_sec = None if (raw_cookie_sec is None or raw_cookie_sec == "") else _bool(raw_cookie_sec, False)
    defaults = {
        "controller": "aegistwin-controller@aegistwin.local",
        "reports": "aegistwin-reports@aegistwin.local",
        "document": "aegistwin-document@aegistwin.local",
        "analytics": "aegistwin-analytics@aegistwin.local",
        "document-caller": "aegistwin-document-caller@aegistwin.local",
        "firestore-db": "(default)",
        "document-service-url": "http://127.0.0.1:8000/document-service",
    }
    fb_names = {
        logical: (e(var, defaults.get(logical, "")) or defaults.get(logical, "")).strip()
        for logical, var in FIREBASE_RESOURCE_VARS.items()
    }
    fb_names["firestore-db"] = _resolve_alias(e, "FIREBASE_FIRESTORE_DATABASE", "FIREBASE_DATABASE_ID", "(default)")
    per_user_pw = {}
    for lid, key in (
        ("controller", "CONTROLLER"),
        ("reports", "REPORTS"),
        ("document", "DOCUMENT"),
        ("analytics", "ANALYTICS"),
        ("document-caller", "DOCUMENT_CALLER"),
    ):
        val = _resolve_alias(e, f"FIREBASE_{key}_PASSWORD", f"FIREBASE_SYNTHETIC_{key}_PASSWORD", "")
        if val:
            per_user_pw[lid] = val

    api_key = _resolve_alias(e, "FIREBASE_WEB_API_KEY", "FIREBASE_API_KEY", "")
    s = Settings(
        app_name=e("APP_NAME", "AegisTwin"),
        mode=mode,
        firebase_project_id="" if mode == "fixture" else (e("FIREBASE_PROJECT_ID", "") or "").strip(),
        firebase_project_number="" if mode == "fixture" else (e("FIREBASE_PROJECT_NUMBER", "") or "").strip(),
        firebase_web_api_key="" if mode == "fixture" else api_key,
        firebase_auth_domain="" if mode == "fixture" else (e("FIREBASE_AUTH_DOMAIN", "") or "").strip(),
        firestore_database=fb_names.get("firestore-db", "(default)"),
        local_document_service_url=fb_names.get("document-service-url", "http://127.0.0.1:8000/document-service"),
        document_service_timeout_seconds=max(15.0, min(120.0, float(e("DOCUMENT_SERVICE_TIMEOUT_SECONDS", "75")))),
        firebase_names=fb_names,
        controller_email=fb_names["controller"],
        reports_email=fb_names["reports"],
        document_email=fb_names["document"],
        analytics_email=fb_names["analytics"],
        document_caller_email=fb_names["document-caller"],
        synthetic_user_password=(e("AEGIS_SYNTHETIC_USER_PASSWORD", "") or "").strip(),
        synthetic_user_passwords=per_user_pw,
        dry_run=_bool(e("AEGIS_DRY_RUN"), True),
        require_approval=_bool(e("REQUIRE_HUMAN_APPROVAL"), True),
        approval_ttl_seconds=int(e("APPROVAL_TTL_SECONDS", "900")),
        authorization_wait_timeout_seconds=int(e("AUTHORIZATION_WAIT_TIMEOUT_SECONDS", "900")),
        backend_host=e("BACKEND_HOST", "127.0.0.1"),
        backend_port=int(e("BACKEND_PORT", "8000")),
        database_url=db_url,
        frontend_url=e("FRONTEND_URL", "http://localhost:5173"),
        api_token=e("AEGIS_API_TOKEN", "") or "",
        operator_secret=e("AEGIS_OPERATOR_SECRET", "") or "",
        session_ttl_seconds=int(e("AEGIS_SESSION_TTL_SECONDS", "3600")),
        cookie_secure=cookie_sec,
        authorized_operator_principals=[
            x.strip() for x in (e("AEGIS_AUTHORIZED_OPERATOR_PRINCIPALS", "") or "").split(",") if x.strip()
        ],
        event_poll_enabled=_bool(e("EVENT_POLL_ENABLED"), True),
        audit_log_poll_seconds=int(e("AUDIT_LOG_POLL_SECONDS", "60")),
        correlation_window_seconds=int(e("THREAT_CORRELATION_WINDOW_SECONDS", "60")),
        abnormal_request_threshold=int(e("ABNORMAL_REQUEST_THRESHOLD", "10")),
        incident_merge_window_seconds=int(e("INCIDENT_MERGE_WINDOW_SECONDS", "900")),
        live_evidence_timeout_seconds=int(e("LIVE_EVIDENCE_TIMEOUT_SECONDS", "120")),
        live_evidence_poll_seconds=int(e("LIVE_EVIDENCE_POLL_SECONDS", "2")),
        drift_check_enabled=_bool(e("DRIFT_CHECK_ENABLED"), True),
        expected_source_cidrs=[
            x.strip() for x in (e("AEGIS_EXPECTED_SOURCE_CIDRS", "") or "").split(",") if x.strip()
        ],
        max_runs_per_day=int(e("AEGIS_MAX_RUNS_PER_DAY", "10")),
        max_probe_calls_per_run=int(e("AEGIS_MAX_PROBE_CALLS_PER_RUN", "25")),
        max_firestore_ops_per_day=int(e("AEGIS_MAX_FIRESTORE_OPS_PER_DAY", "1000")),
        max_synthetic_dataset_mb=int(e("AEGIS_MAX_SYNTHETIC_DATASET_MB", "5")),
        spark_billing_confirmed=_bool(e("FIREBASE_SPARK_BILLING_CONFIRMED"), False),
        fixture_dir=_path(e("FIXTURE_DIRECTORY"), "./data/fixtures"),
        snapshot_dir=_path(e("SNAPSHOT_DIRECTORY"), "./snapshots"),
        report_dir=_path(e("REPORT_DIRECTORY"), "./reports"),
        verification_retries=int(e("VERIFICATION_RETRIES", "5")),
        verification_backoff_seconds=float(e("VERIFICATION_BACKOFF_SECONDS", "1.5")),
    )
    if not s.require_approval:
        s.require_approval = True
    s.validate()
    return s


@lru_cache
def get_settings() -> Settings:
    return load_settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
