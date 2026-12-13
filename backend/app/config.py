"""Application configuration loaded from environment variables / .env."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = REPO_ROOT / "data"


class ConfigError(ValueError):
    """Raised when configuration is invalid for the selected mode."""


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _path(value: str | None, default: str) -> Path:
    p = Path(value or default)
    return p if p.is_absolute() else (REPO_ROOT / p).resolve()


# Logical lab id -> environment variable holding the real AWS name (AWS mode).
AWS_NAME_VARS = {
    "lab-reports-user": "REPORTS_USER_NAME",
    "lab-document-user": "DOCUMENT_USER_NAME",
    "lab-analytics-role": "ANALYTICS_ROLE_NAME",
    "lab-lambda-role": "LAMBDA_ROLE_NAME",
    "aegis-sensitive-data": "SENSITIVE_BUCKET_NAME",
    "aegis-report-assets": "REPORT_BUCKET_NAME",
    "aegis-cloudtrail-logs": "CLOUDTRAIL_BUCKET_NAME",
    "aegis-customers": "DYNAMODB_TABLE_NAME",
    "aegis-document-service": "LAMBDA_FUNCTION_NAME",
}


@dataclass
class Settings:
    app_name: str = "AegisTwin"
    mode: str = "fixture"
    aws_region: str = "us-east-1"
    aws_profile: str | None = None
    allowed_account_id: str = ""
    reports_test_profile: str | None = None
    document_test_profile: str | None = None
    designated_keys: dict[str, str] = field(default_factory=dict)
    lab_prefix: str = "aegistwin-lab"
    tag_key: str = "aegistwin"
    tag_value: str = "lab"
    dry_run: bool = True
    require_approval: bool = True
    approval_ttl_seconds: int = 900
    backend_host: str = "127.0.0.1"
    backend_port: int = 8000
    database_url: str = "sqlite:///./aegistwin.db"
    frontend_url: str = "http://localhost:5173"
    # Direct incident-route workflow for incidents NOT owned by a scenario run (replayed/diagnostic data only).
    # Off by default: the scenario workspace is the only user-facing workflow. The test-suite enables it to keep
    # exercising the internal incident engine's safety controls directly.
    legacy_incident_workflow: bool = field(default_factory=lambda: os.environ.get("AEGIS_LEGACY_INCIDENT_WORKFLOW", "").lower() in ("1", "true", "yes"))
    api_token: str = ""  # optional; when set every /api call except /api/health needs "Authorization: Bearer <token>"
    operator_secret: str = ""  # explicit application operator session login secret (Live AWS mutations require session auth)
    session_ttl_seconds: int = 3600
    cookie_secure: bool | None = None
    org_read_profile: str | None = None  # optional Organizations read-only profile (validated against org + lab account)
    # Optional authorized organization ID; when set, an org read profile from any other organization is rejected.
    expected_org_id: str | None = None
    legacy_database_path: Path | None = None
    event_poll_enabled: bool = True
    correlation_window_seconds: int = 60
    abnormal_request_threshold: int = 10
    incident_merge_window_seconds: int = 900
    live_evidence_timeout_seconds: int = 1800
    live_evidence_poll_seconds: int = 5
    aws_names: dict[str, str] = field(default_factory=dict)
    operator_user_name: str = ""
    # Additional explicitly authorized operator principals (exact IAM user/role ARNs in the lab account), optional.
    authorized_operator_arns: list[str] = field(default_factory=list)
    sqs_queue_url: str = ""
    cloudtrail_name: str = ""
    eventbridge_rules: list[str] = field(default_factory=list)
    cloudtrail_global_regions: list[str] = field(default_factory=lambda: ["us-east-1"])  # where global IAM events land
    cloudtrail_log_poll_seconds: int = 60
    drift_check_enabled: bool = True
    expected_source_cidrs: list[str] = field(default_factory=list)  # deployment override for the identities' expected networks
    fixture_dir: Path = DATA_DIR / "fixtures"
    snapshot_dir: Path = REPO_ROOT / "snapshots"
    report_dir: Path = REPO_ROOT / "reports"
    runtime_dir: Path = DATA_DIR / "runtime"
    # Live IAM changes (notably Deny on lambda:InvokeFunction) were observed to take longer than 30 s to be enforced;
    # 10 retries with waits capped at 30 s allow ~4 minutes, and a probe that has already settled returns at once.
    verification_retries: int = 10
    verification_backoff_seconds: float = 2.0

    @property
    def is_fixture(self) -> bool:
        return self.mode == "fixture"

    @property
    def mode_label(self) -> str:
        return "Fixture" if self.mode == "fixture" else "Live AWS"

    @property
    def environment_id(self) -> str:
        if self.mode == "fixture":
            return "fixture:local"
        return f"aws:{self.allowed_account_id}:{self.aws_region}"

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
        if self.mode not in {"fixture", "aws"}:
            raise ConfigError(f"AEGIS_MODE must be 'fixture' or 'aws', got {self.mode!r}")
        if self.live_evidence_timeout_seconds <= 0 or self.live_evidence_poll_seconds <= 0:
            raise ConfigError("LIVE_EVIDENCE_TIMEOUT_SECONDS and LIVE_EVIDENCE_POLL_SECONDS must be positive")
        if self.mode == "aws":
            missing = []
            if not self.allowed_account_id or not self.allowed_account_id.isdigit() or len(self.allowed_account_id) != 12:
                missing.append("AEGIS_ALLOWED_ACCOUNT_ID (12 digits)")
            for logical, var in AWS_NAME_VARS.items():
                if not self.aws_names.get(logical):
                    missing.append(var)
            if not self.operator_user_name and not self.authorized_operator_arns:
                missing.append("OPERATOR_USER_NAME or AEGIS_AUTHORIZED_OPERATOR_ARNS (authorized operator identity)")
            for arn in self.authorized_operator_arns:
                if not arn.startswith(f"arn:aws:iam::{self.allowed_account_id}:") or not (":user/" in arn or ":role/" in arn):
                    missing.append(f"AEGIS_AUTHORIZED_OPERATOR_ARNS entry {arn!r} must be an IAM user/role ARN in the lab account")
            if not self.sqs_queue_url and self.event_poll_enabled:
                missing.append("SQS_QUEUE_URL")
            if missing:
                raise ConfigError("AWS mode configuration incomplete: " + ", ".join(missing))

    def public_dict(self) -> dict:
        return {
            "mode": self.mode,
            "mode_label": self.mode_label,
            "environment_id": self.environment_id,
            "region": self.aws_region,
            "dry_run": self.dry_run,
            "dry_run_blocked": self.mode == "aws" and self.dry_run,
            "require_approval": self.require_approval,
            "allowed_account_configured": bool(self.allowed_account_id),
            "operator_auth_configured": self.operator_auth_configured,
            "org_read_profile_configured": bool(self.org_read_profile),
            "event_poll_enabled": self.event_poll_enabled,
            "correlation_window_seconds": self.correlation_window_seconds,
            "abnormal_request_threshold": self.abnormal_request_threshold,
        }


def load_settings(env_file: Path | None = None) -> Settings:
    load_dotenv(env_file or REPO_ROOT / ".env", override=False)
    e = os.environ.get
    mode = (e("AEGIS_MODE", "fixture") or "fixture").strip().lower()
    raw_db_url = (e("DATABASE_URL", "") or "").strip()
    legacy_db: Path | None = None
    default_legacy = (REPO_ROOT / "backend" / "aegistwin.db").resolve()
    if not raw_db_url or raw_db_url == "sqlite:///./aegistwin.db":
        db_name = "aegistwin_fixture.db" if mode == "fixture" else "aegistwin_aws.db"
        db_url = f"sqlite:///./{db_name}"
        if default_legacy.exists():
            legacy_db = default_legacy
    else:
        db_url = raw_db_url
    if db_url.startswith("sqlite:///./"):
        db_url = "sqlite:///" + str((REPO_ROOT / "backend" / db_url[len("sqlite:///./"):]).resolve()).replace("\\", "/")
    raw_cookie_sec = e("AEGIS_COOKIE_SECURE")
    cookie_sec = None if (raw_cookie_sec is None or raw_cookie_sec == "") else _bool(raw_cookie_sec, False)
    s = Settings(
        app_name=e("APP_NAME", "AegisTwin"),
        mode=mode,
        aws_region=e("AWS_REGION", "us-east-1"),
        aws_profile=e("AWS_PROFILE") or None,
        allowed_account_id=(e("AEGIS_ALLOWED_ACCOUNT_ID", "") or "").strip(),
        reports_test_profile=e("AEGIS_REPORTS_TEST_PROFILE") or None,
        document_test_profile=e("AEGIS_DOCUMENT_TEST_PROFILE") or None,
        designated_keys={k: v for k, v in {
            "lab-reports-user": e("REPORTS_USER_ACCESS_KEY_ID", ""),
            "lab-document-user": e("DOCUMENT_USER_ACCESS_KEY_ID", ""),
        }.items() if v},
        lab_prefix=e("LAB_RESOURCE_PREFIX", "aegistwin-lab"),
        tag_key=e("LAB_TAG_KEY", "aegistwin"),
        tag_value=e("LAB_TAG_VALUE", "lab"),
        dry_run=_bool(e("AEGIS_DRY_RUN"), True),
        require_approval=_bool(e("REQUIRE_HUMAN_APPROVAL"), True),
        approval_ttl_seconds=int(e("APPROVAL_TTL_SECONDS", "900")),
        backend_host=e("BACKEND_HOST", "127.0.0.1"),
        backend_port=int(e("BACKEND_PORT", "8000")),
        database_url=db_url,
        frontend_url=e("FRONTEND_URL", "http://localhost:5173"),
        api_token=e("AEGIS_API_TOKEN", "") or "",
        operator_secret=e("AEGIS_OPERATOR_SECRET", "") or "",
        session_ttl_seconds=int(e("AEGIS_SESSION_TTL_SECONDS", "3600")),
        cookie_secure=cookie_sec,
        org_read_profile=e("AEGIS_ORG_READ_PROFILE") or None,
        expected_org_id=e("AEGIS_EXPECTED_ORG_ID") or None,
        legacy_database_path=legacy_db,
        event_poll_enabled=_bool(e("EVENT_POLL_ENABLED"), True),
        correlation_window_seconds=int(e("THREAT_CORRELATION_WINDOW_SECONDS", "60")),
        abnormal_request_threshold=int(e("ABNORMAL_REQUEST_THRESHOLD", "10")),
        incident_merge_window_seconds=int(e("INCIDENT_MERGE_WINDOW_SECONDS", "900")),
        live_evidence_timeout_seconds=int(e("LIVE_EVIDENCE_TIMEOUT_SECONDS", "1800")),
        live_evidence_poll_seconds=int(e("LIVE_EVIDENCE_POLL_SECONDS", "5")),
        aws_names={k: e(v, "") for k, v in AWS_NAME_VARS.items() if e(v, "")},
        operator_user_name=e("OPERATOR_USER_NAME", ""),
        authorized_operator_arns=[x.strip() for x in (e("AEGIS_AUTHORIZED_OPERATOR_ARNS", "") or "").split(",") if x.strip()],
        sqs_queue_url=e("SQS_QUEUE_URL", ""),
        cloudtrail_name=e("CLOUDTRAIL_NAME", ""),
        eventbridge_rules=[x.strip() for x in (e("EVENTBRIDGE_RULE_NAMES", "") or "").split(",") if x.strip()],
        cloudtrail_global_regions=[x.strip() for x in (e("CLOUDTRAIL_GLOBAL_REGIONS", "us-east-1") or "us-east-1").split(",") if x.strip()],
        cloudtrail_log_poll_seconds=int(e("CLOUDTRAIL_LOG_POLL_SECONDS", "60")),
        drift_check_enabled=_bool(e("DRIFT_CHECK_ENABLED"), True),
        expected_source_cidrs=[x.strip() for x in (e("AEGIS_EXPECTED_SOURCE_CIDRS", "") or "").split(",") if x.strip()],
        fixture_dir=_path(e("FIXTURE_DIRECTORY"), "./data/fixtures"),
        snapshot_dir=_path(e("SNAPSHOT_DIRECTORY"), "./snapshots"),
        report_dir=_path(e("REPORT_DIRECTORY"), "./reports"),
    )
    if not s.require_approval:
        # Approval is a hard safety requirement of this project; the flag is informational only.
        s.require_approval = True
    s.validate()
    return s


@lru_cache
def get_settings() -> Settings:
    return load_settings()
