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


# Logical lab id -> environment variable holding the real GCP identifier (Live GCP mode).
GCP_RESOURCE_VARS = {
    "controller": "GCP_CONTROLLER_SERVICE_ACCOUNT",
    "reports": "GCP_REPORTS_SERVICE_ACCOUNT",
    "document": "GCP_DOCUMENT_SERVICE_ACCOUNT",
    "analytics": "GCP_ANALYTICS_SERVICE_ACCOUNT",
    "document-caller": "GCP_DOCUMENT_CALLER_SERVICE_ACCOUNT",
    "sensitive-bucket": "GCP_SENSITIVE_BUCKET",
    "report-bucket": "GCP_REPORT_BUCKET",
    "firestore-db": "GCP_FIRESTORE_DATABASE",
    "document-service": "GCP_DOCUMENT_SERVICE",
    "document-service-url": "GCP_DOCUMENT_SERVICE_URL",
    "logging-sink": "GCP_LOGGING_SINK",
    "pubsub-topic": "GCP_PUBSUB_TOPIC",
    "pubsub-subscription": "GCP_PUBSUB_SUBSCRIPTION",
}

REQUIRED_GCP_VARS = (
    "GCP_CONTROLLER_SERVICE_ACCOUNT",
    "GCP_REPORTS_SERVICE_ACCOUNT",
    "GCP_DOCUMENT_SERVICE_ACCOUNT",
    "GCP_ANALYTICS_SERVICE_ACCOUNT",
    "GCP_DOCUMENT_CALLER_SERVICE_ACCOUNT",
    "GCP_SENSITIVE_BUCKET",
    "GCP_REPORT_BUCKET",
    "GCP_DOCUMENT_SERVICE",
    "GCP_DOCUMENT_SERVICE_URL",
)


@dataclass
class Settings:
    app_name: str = "AegisTwin"
    mode: str = "fixture"
    provider: str = "gcp"
    gcp_project_id: str = ""
    gcp_project_number: str = ""
    gcp_region: str = "us-central1"
    gcp_quota_project_id: str = ""
    gcp_impersonate_controller: bool = True
    gcp_names: dict[str, str] = field(default_factory=dict)

    controller_service_account: str = ""
    reports_service_account: str = ""
    document_service_account: str = ""
    analytics_service_account: str = ""
    document_caller_service_account: str = ""
    sensitive_bucket: str = ""
    report_bucket: str = ""
    firestore_database: str = "(default)"
    document_service: str = ""
    document_service_url: str = ""
    logging_sink: str = ""
    pubsub_topic: str = ""
    pubsub_subscription: str = ""

    dry_run: bool = True
    require_approval: bool = True
    approval_ttl_seconds: int = 900
    authorization_wait_timeout_seconds: int = 900
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    database_url: str = "sqlite:///./aegistwin_fixture_gcp.db"
    frontend_url: str = "http://localhost:5173"
    # Direct incident-route workflow for incidents NOT owned by a scenario run (replayed/diagnostic data only).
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
    live_evidence_timeout_seconds: int = 1800
    live_evidence_poll_seconds: int = 5
    drift_check_enabled: bool = True
    expected_source_cidrs: list[str] = field(default_factory=list)

    # Free-tier operational bounds (application-level limits, not hard GCP billing caps).
    max_runs_per_day: int = 25
    max_probe_calls_per_run: int = 40
    max_synthetic_dataset_mb: int = 10

    fixture_dir: Path = DATA_DIR / "fixtures"
    snapshot_dir: Path = REPO_ROOT / "snapshots"
    report_dir: Path = REPO_ROOT / "reports"
    runtime_dir: Path = DATA_DIR / "runtime"
    verification_retries: int = 10
    verification_backoff_seconds: float = 2.0

    @property
    def is_fixture(self) -> bool:
        return self.mode == "fixture"

    @property
    def region(self) -> str:
        return self.gcp_region

    @property
    def mode_label(self) -> str:
        return "Fixture" if self.mode == "fixture" else "Live GCP"

    @property
    def environment_id(self) -> str:
        if self.mode == "fixture":
            return "fixture:local"
        return f"gcp:{self.gcp_project_id}:{self.gcp_project_number}:{self.gcp_region}"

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

    def should_use_secure_cookie(self, request_scheme: str | None = None) -> bool:
        if self.cookie_secure is not None:
            return self.cookie_secure
        if request_scheme == "https" or self.frontend_url.lower().startswith("https://"):
            return True
        return False

    def validate(self) -> None:
        if self.mode not in {"fixture", "gcp"}:
            raise ConfigError(f"AEGIS_MODE must be 'fixture' or 'gcp', got {self.mode!r}")
        if self.live_evidence_timeout_seconds <= 0 or self.live_evidence_poll_seconds <= 0:
            raise ConfigError("LIVE_EVIDENCE_TIMEOUT_SECONDS and LIVE_EVIDENCE_POLL_SECONDS must be positive")
        if self.authorization_wait_timeout_seconds <= 0:
            raise ConfigError("AUTHORIZATION_WAIT_TIMEOUT_SECONDS must be positive")
        if self.audit_log_poll_seconds <= 0:
            raise ConfigError("AUDIT_LOG_POLL_SECONDS must be positive")
        if self.max_runs_per_day <= 0 or self.max_probe_calls_per_run <= 0 or self.max_synthetic_dataset_mb <= 0:
            raise ConfigError("Free-tier operational limits must be positive")
        if self.mode == "gcp":
            missing: list[str] = []
            if not self.gcp_project_id or not _PROJECT_ID_RE.match(self.gcp_project_id):
                missing.append("GCP_PROJECT_ID (valid GCP project ID)")
            if not self.gcp_project_number or not self.gcp_project_number.isdigit():
                missing.append("GCP_PROJECT_NUMBER (numeric project number)")
            for var in REQUIRED_GCP_VARS:
                val = self.gcp_names.get(_var_to_logical(var)) or ""
                if not val:
                    missing.append(var)
            for logical in ("controller", "reports", "document", "analytics", "document-caller"):
                sa = self.gcp_names.get(logical, "")
                if sa and "@" not in sa:
                    missing.append(f"{GCP_RESOURCE_VARS[logical]} ({sa!r} must be a service account email)")
            if self.document_service_url and not self.document_service_url.startswith("https://"):
                missing.append("GCP_DOCUMENT_SERVICE_URL (must be https://)")
            if self.event_poll_enabled and not self.pubsub_subscription:
                missing.append("GCP_PUBSUB_SUBSCRIPTION")
            if missing:
                raise ConfigError("Live GCP mode configuration incomplete: " + ", ".join(missing))

    def public_dict(self) -> dict:
        return {
            "provider": self.provider,
            "mode": self.mode,
            "mode_label": self.mode_label,
            "environment_id": self.environment_id,
            "project_id": self.gcp_project_id if not self.is_fixture else "aegistwin-fixture-lab",
            "project_number": self.gcp_project_number if not self.is_fixture else "000000000000",
            "region": self.gcp_region,
            "dry_run": self.dry_run,
            "dry_run_blocked": self.mode == "gcp" and self.dry_run,
            "require_approval": self.require_approval,
            "project_configured": bool(self.gcp_project_id and self.gcp_project_number),
            "operator_auth_configured": self.operator_auth_configured,
            "impersonation_enabled": self.gcp_impersonate_controller,
            "event_poll_enabled": self.event_poll_enabled,
            "correlation_window_seconds": self.correlation_window_seconds,
            "abnormal_request_threshold": self.abnormal_request_threshold,
            "authorization_wait_timeout_seconds": self.authorization_wait_timeout_seconds,
            "free_tier_limits": {
                "max_runs_per_day": self.max_runs_per_day,
                "max_probe_calls_per_run": self.max_probe_calls_per_run,
                "max_synthetic_dataset_mb": self.max_synthetic_dataset_mb,
                "billing_cap_guarantee": False,
            },
        }


def _var_to_logical(var: str) -> str:
    for logical, env_var in GCP_RESOURCE_VARS.items():
        if env_var == var:
            return logical
    return var


def load_settings(env_file: Path | None = None) -> Settings:
    load_dotenv(env_file or REPO_ROOT / ".env", override=False)
    e = os.environ.get
    mode = (e("AEGIS_MODE", "fixture") or "fixture").strip().lower()
    raw_db_url = (e("DATABASE_URL", "") or "").strip()
    if not raw_db_url or raw_db_url in {"sqlite:///./aegistwin.db", "sqlite:///./aegistwin_fixture.db", "sqlite:///./aegistwin_aws.db"}:
        db_name = "aegistwin_fixture_gcp.db" if mode == "fixture" else "aegistwin_gcp.db"
        db_url = f"sqlite:///./{db_name}"
    else:
        db_url = raw_db_url
    if db_url.startswith("sqlite:///./"):
        db_url = "sqlite:///" + str((REPO_ROOT / "backend" / db_url[len("sqlite:///./"):]).resolve()).replace("\\", "/")

    raw_cookie_sec = e("AEGIS_COOKIE_SECURE")
    cookie_sec = None if (raw_cookie_sec is None or raw_cookie_sec == "") else _bool(raw_cookie_sec, False)
    gcp_names = {logical: (e(var, "") or "").strip() for logical, var in GCP_RESOURCE_VARS.items() if (e(var, "") or "").strip()}
    if "firestore-db" not in gcp_names:
        gcp_names["firestore-db"] = (e("GCP_FIRESTORE_DATABASE", "(default)") or "(default)").strip()

    s = Settings(
        app_name=e("APP_NAME", "AegisTwin"),
        mode=mode,
        gcp_project_id=(e("GCP_PROJECT_ID", "") or "").strip(),
        gcp_project_number=(e("GCP_PROJECT_NUMBER", "") or "").strip(),
        gcp_region=(e("GCP_REGION", "us-central1") or "us-central1").strip(),
        gcp_quota_project_id=(e("GCP_QUOTA_PROJECT_ID", "") or "").strip(),
        gcp_impersonate_controller=_bool(e("GCP_IMPERSONATE_CONTROLLER"), True),
        gcp_names=gcp_names,
        controller_service_account=gcp_names.get("controller", ""),
        reports_service_account=gcp_names.get("reports", ""),
        document_service_account=gcp_names.get("document", ""),
        analytics_service_account=gcp_names.get("analytics", ""),
        document_caller_service_account=gcp_names.get("document-caller", ""),
        sensitive_bucket=gcp_names.get("sensitive-bucket", ""),
        report_bucket=gcp_names.get("report-bucket", ""),
        firestore_database=gcp_names.get("firestore-db", "(default)"),
        document_service=gcp_names.get("document-service", ""),
        document_service_url=gcp_names.get("document-service-url", ""),
        logging_sink=gcp_names.get("logging-sink", ""),
        pubsub_topic=gcp_names.get("pubsub-topic", ""),
        pubsub_subscription=gcp_names.get("pubsub-subscription", ""),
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
        live_evidence_timeout_seconds=int(e("LIVE_EVIDENCE_TIMEOUT_SECONDS", "1800")),
        live_evidence_poll_seconds=int(e("LIVE_EVIDENCE_POLL_SECONDS", "5")),
        drift_check_enabled=_bool(e("DRIFT_CHECK_ENABLED"), True),
        expected_source_cidrs=[
            x.strip() for x in (e("AEGIS_EXPECTED_SOURCE_CIDRS", "") or "").split(",") if x.strip()
        ],
        max_runs_per_day=int(e("AEGIS_MAX_RUNS_PER_DAY", "25")),
        max_probe_calls_per_run=int(e("AEGIS_MAX_PROBE_CALLS_PER_RUN", "40")),
        max_synthetic_dataset_mb=int(e("AEGIS_MAX_SYNTHETIC_DATASET_MB", "10")),
        fixture_dir=_path(e("FIXTURE_DIRECTORY"), "./data/fixtures"),
        snapshot_dir=_path(e("SNAPSHOT_DIRECTORY"), "./snapshots"),
        report_dir=_path(e("REPORT_DIRECTORY"), "./reports"),
        verification_retries=int(e("VERIFICATION_RETRIES", "10")),
        verification_backoff_seconds=float(e("VERIFICATION_BACKOFF_SECONDS", "2.0")),
    )
    if not s.require_approval:
        s.require_approval = True
    s.validate()
    return s


@lru_cache
def get_settings() -> Settings:
    return load_settings()
