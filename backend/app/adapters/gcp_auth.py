"""Keyless GCP authentication, ADC verification, and controlled service-account impersonation.

Never logs OAuth access tokens, OIDC ID tokens, Authorization headers, private keys, or secrets.
"""
from __future__ import annotations

import logging
from typing import Any

from ..config import Settings
from ..core.lab_model import LabMap

log = logging.getLogger("aegistwin.gcp.auth")

CLOUD_PLATFORM_SCOPE = ["https://www.googleapis.com/auth/cloud-platform"]


class GcpAuthError(RuntimeError):
    """Raised when ADC or configured impersonation cannot establish a valid GCP identity."""


def load_base_credentials(settings: Settings):
    """Load Google Application Default Credentials and configured quota project (if set)."""
    import google.auth

    creds, adc_project = google.auth.default(scopes=CLOUD_PLATFORM_SCOPE)
    quota_project = settings.gcp_quota_project_id or getattr(creds, "quota_project_id", None)
    if quota_project and hasattr(creds, "with_quota_project"):
        creds = creds.with_quota_project(quota_project)
    return creds, adc_project, quota_project


def impersonated_credentials(
    source_credentials,
    target_sa_email: str,
    *,
    scopes: list[str] | None = None,
    lifetime_seconds: int = 600,
    delegates: list[str] | None = None,
):
    """Wrap source ADC credentials with short-lived IAM Credentials API impersonation."""
    from google.auth import impersonated_credentials as ic

    return ic.Credentials(
        source_credentials=source_credentials,
        target_principal=target_sa_email,
        target_scopes=scopes or CLOUD_PLATFORM_SCOPE,
        delegates=delegates,
        lifetime=lifetime_seconds,
    )


def cloud_run_authorized_session(source_credentials, target_sa_email: str, service_url: str, *, lifetime_seconds: int = 300):
    """Build an AuthorizedSession minting an OIDC ID token for authenticated private Cloud Run invocation."""
    from google.auth import impersonated_credentials as ic
    from google.auth.transport.requests import AuthorizedSession

    target_creds = impersonated_credentials(source_credentials, target_sa_email, lifetime_seconds=lifetime_seconds)
    id_creds = ic.IDTokenCredentials(
        target_credentials=target_creds,
        target_audience=service_url.rstrip("/"),
        include_email=True,
    )
    return AuthorizedSession(id_creds)


def controller_credentials(settings: Settings):
    """Return effective GCP credentials used by the AegisTwin controller runtime."""
    base_creds, adc_project, quota_project = load_base_credentials(settings)
    if settings.gcp_impersonate_controller and settings.controller_service_account:
        effective = impersonated_credentials(base_creds, settings.controller_service_account, lifetime_seconds=900)
        return effective, adc_project, quota_project, settings.controller_service_account, True
    return base_creds, adc_project, quota_project, getattr(base_creds, "service_account_email", None), False


def build_client_bundle(settings: Settings, sa_email: str, base_creds=None) -> dict[str, Any]:
    """Build impersonated storage, firestore, iam_credentials, and Cloud Run HTTP session for a controlled lab identity."""
    from google.cloud import firestore, iam_credentials_v1, storage

    if base_creds is None:
        base_creds, _, _, _, _ = controller_credentials(settings)
    imp = impersonated_credentials(base_creds, sa_email, lifetime_seconds=600)
    bundle: dict[str, Any] = {
        "project_id": settings.gcp_project_id,
        "sa_email": sa_email,
        "credentials": imp,
        "storage": storage.Client(project=settings.gcp_project_id, credentials=imp),
        "firestore": firestore.Client(
            project=settings.gcp_project_id,
            database=settings.firestore_database or "(default)",
            credentials=imp,
        ),
        "iam_credentials": iam_credentials_v1.IAMCredentialsClient(credentials=imp),
    }
    service_url = settings.document_service_url
    if service_url:
        bundle["run_http"] = cloud_run_authorized_session(base_creds, sa_email, service_url, lifetime_seconds=300)
    else:
        bundle["run_http"] = None
    return bundle


def _caller_email_from_creds(creds) -> str | None:
    sa_email = getattr(creds, "service_account_email", None)
    if sa_email and sa_email != "default":
        return str(sa_email)
    return getattr(creds, "signer_email", None)


def validate_operator(settings: Settings, lab: LabMap) -> dict[str, Any]:
    """Verify ADC, active dedicated GCP project, project number, and effective execution identity."""
    pid = settings.gcp_project_id
    if not pid:
        return {
            "status": "FAIL",
            "caller_principal": None,
            "effective_principal": None,
            "project_id": None,
            "project_number": None,
            "quota_project": None,
            "impersonated": False,
            "detail": "GCP_PROJECT_ID is not configured.",
        }
    try:
        from google.cloud import iam_credentials_v1, resourcemanager_v3
        from google.protobuf import duration_pb2

        creds, adc_project, quota_project, imp_email, impersonated = controller_credentials(settings)
        rm = resourcemanager_v3.ProjectsClient(credentials=creds)
        proj = rm.get_project(name=f"projects/{pid}")
        actual_pid = proj.project_id
        actual_num = str(proj.name).split("/")[-1] if proj.name else ""
        if actual_pid != pid:
            return {
                "status": "FAIL",
                "caller_principal": _caller_email_from_creds(creds),
                "effective_principal": imp_email,
                "project_id": actual_pid,
                "project_number": actual_num,
                "quota_project": quota_project,
                "impersonated": impersonated,
                "detail": f"Configured GCP_PROJECT_ID ({pid}) does not match live project ID ({actual_pid}).",
            }
        if proj.state.name != "ACTIVE":
            return {
                "status": "FAIL",
                "caller_principal": _caller_email_from_creds(creds),
                "effective_principal": imp_email,
                "project_id": actual_pid,
                "project_number": actual_num,
                "quota_project": quota_project,
                "impersonated": impersonated,
                "detail": f"Configured project {pid} is in state {proj.state.name}, not ACTIVE.",
            }
        if settings.gcp_project_number and actual_num != settings.gcp_project_number:
            return {
                "status": "FAIL",
                "caller_principal": _caller_email_from_creds(creds),
                "effective_principal": imp_email,
                "project_id": actual_pid,
                "project_number": actual_num,
                "quota_project": quota_project,
                "impersonated": impersonated,
                "detail": f"Configured GCP_PROJECT_NUMBER ({settings.gcp_project_number}) does not match live project number ({actual_num}).",
            }
        effective = imp_email or _caller_email_from_creds(creds) or "adc-user-credentials"
        if impersonated and imp_email:
            # Verify impersonation actually works before trusting imp_email
            iam_cred = iam_credentials_v1.IAMCredentialsClient(credentials=load_base_credentials(settings)[0])
            iam_cred.generate_access_token(
                name=f"projects/-/serviceAccounts/{imp_email}",
                scope=CLOUD_PLATFORM_SCOPE,
                lifetime=duration_pb2.Duration(seconds=60),
            )
        return {
            "status": "PASS",
            "caller_principal": effective,
            "effective_principal": effective,
            "project_id": actual_pid,
            "project_number": actual_num,
            "adc_project": adc_project,
            "quota_project": quota_project,
            "impersonated": impersonated,
            "detail": (
                f"Authenticated via impersonated controller {effective} against active project {actual_pid} (#{actual_num})."
                if impersonated
                else f"Authenticated via ADC ({effective}) against active project {actual_pid} (#{actual_num})."
            ),
        }
    except Exception as exc:  # noqa: BLE001
        log.warning("GCP operator validation failed: %s", type(exc).__name__)
        return {
            "status": "FAIL",
            "caller_principal": settings.controller_service_account or None,
            "effective_principal": settings.controller_service_account or None,
            "project_id": pid,
            "project_number": settings.gcp_project_number or None,
            "quota_project": settings.gcp_quota_project_id or None,
            "impersonated": bool(settings.gcp_impersonate_controller and settings.controller_service_account),
            "detail": f"{type(exc).__name__}: {str(exc)[:220]}",
        }


def check_test_identity_binding(settings: Settings, lab: LabMap, principal: str) -> dict[str, Any]:
    """Read-only verification that a controlled lab service account exists, is enabled, and can be impersonated."""
    if principal not in lab.names and principal not in {"reports", "document-caller"}:
        return {"status": "FAIL", "detail": f"Unknown lab service account logical ID '{principal}'."}
    sa_email = lab.sa_email(principal)
    try:
        from google.cloud import iam_admin_v1, iam_credentials_v1
        from google.protobuf import duration_pb2

        creds, _, _, _, _ = controller_credentials(settings)
        iam_admin = iam_admin_v1.IAMClient(credentials=creds)
        sa = iam_admin.get_service_account(name=f"projects/{settings.gcp_project_id}/serviceAccounts/{sa_email}")
        if sa.disabled:
            return {"status": "FAIL", "detail": f"Controlled service account {sa_email} is currently disabled."}
        iam_cred = iam_credentials_v1.IAMCredentialsClient(credentials=creds)
        iam_cred.generate_access_token(
            name=f"projects/-/serviceAccounts/{sa_email}",
            scope=CLOUD_PLATFORM_SCOPE,
            lifetime=duration_pb2.Duration(seconds=60),
        )
        return {
            "status": "PASS",
            "sa_email": sa_email,
            "detail": f"Controlled service account {sa_email} is enabled and controller can mint impersonation tokens.",
        }
    except Exception as exc:  # noqa: BLE001
        return {"status": "FAIL", "sa_email": sa_email, "detail": f"{type(exc).__name__}: {str(exc)[:200]}"}
