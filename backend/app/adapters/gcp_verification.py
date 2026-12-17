"""Independent controlled GCP security and service-availability verification probes."""
from __future__ import annotations

import logging
import sys
from typing import Any

from ..config import REPO_ROOT, Settings
from ..core.lab_model import LabMap, utcnow
from ..core.threat_intelligence import credential_ref
from .fixture import ProbeResult
from .gcp_auth import build_client_bundle, controller_credentials

log = logging.getLogger("aegistwin.gcp.verification")


def _ensure_lab_importable() -> None:
    lab_dir = str(REPO_ROOT / "lab")
    if lab_dir not in sys.path:
        sys.path.insert(0, lab_dir)


def _as_probe_result(raw: dict[str, Any]) -> ProbeResult:
    return ProbeResult(
        outcome=str(raw.get("outcome") or "UNKNOWN"),
        detail=str(raw.get("detail") or ""),
        response=raw.get("response"),
        source="gcp-live",
    )


def run_probe(adapter, spec: dict[str, Any]) -> ProbeResult:
    """Execute one controlled GCP probe using a controlled test identity or stored unexpired token."""
    _ensure_lab_importable()
    from lab.service_checks import (
        firestore_get_customer,
        gcs_get_object,
        generate_impersonated_access_token,
        invoke_cloud_run,
    )

    kind = spec.get("kind")
    settings: Settings = adapter.settings
    lab: LabMap = adapter.lab

    # Scenario 2 residual credential check: use ONLY the already-minted token stored in memory.
    # Never refresh or mint a replacement token!
    if kind == "impersonation_token_use":
        sess = spec.get("session")
        if sess is None:
            return ProbeResult("UNKNOWN", "No session provided in probe spec.", source="gcp-live")
        entry = adapter.impersonation_credentials.get(credential_ref(sess.id))
        if not entry or not entry.get("firestore_client"):
            return ProbeResult(
                "UNKNOWN",
                "Original in-memory temporary credential is unavailable (e.g., backend restarted); "
                "residual token exposure cannot be independently verified without fabricating a new token.",
                source="gcp-live",
            )
        creds = entry.get("credentials")
        exp = getattr(creds, "expiry", None) or entry.get("expires_at")
        if exp and utcnow() > exp.replace(tzinfo=utcnow().tzinfo if exp.tzinfo is None else exp.tzinfo):
            return ProbeResult("CREDENTIAL_EXPIRED", "Observed temporary impersonation token expired naturally.", source="gcp-live")
        res = firestore_get_customer(
            entry["firestore_client"],
            spec.get("customer_id", "CUST001"),
            collection=spec.get("collection", "customers"),
        )
        return _as_probe_result(res)

    principal = spec.get("principal")
    if not principal:
        return ProbeResult("UNKNOWN", "Missing principal in probe specification.", source="gcp-live")
    sa_email = lab.sa_email(principal)
    base_creds, _, _, _, _ = controller_credentials(settings)
    try:
        bundle = build_client_bundle(settings, sa_email, base_creds=base_creds)
    except Exception as exc:  # noqa: BLE001
        return ProbeResult("INVALID_CREDENTIAL", f"Cannot build impersonation bundle for {sa_email}: {type(exc).__name__}", source="gcp-live")

    if kind == "gcs_get":
        res_id = spec.get("resource", "sensitive-bucket")
        bucket_name = lab.names.get(res_id, res_id)
        key = spec.get("object_name") or spec.get("key") or "documents/cust-1001.txt"
        return _as_probe_result(gcs_get_object(bundle["storage"], bucket_name, key))

    if kind == "firestore_get":
        customer_id = spec.get("customer_id", "CUST001")
        return _as_probe_result(firestore_get_customer(bundle["firestore"], customer_id, collection=spec.get("collection", "customers")))

    if kind == "cloud_run_invoke":
        url = settings.document_service_url or lab.names.get("document-service-url", "")
        if not url or not bundle.get("run_http"):
            return ProbeResult("MISSING_RESOURCE", "Cloud Run document service URL is not configured.", source="gcp-live")
        return _as_probe_result(invoke_cloud_run(bundle["run_http"], url, spec.get("customer_id", "CUST001")))

    if kind == "impersonate_sa":
        target_sa = spec.get("target_sa", "analytics")
        target_email = lab.sa_email(target_sa)
        res = generate_impersonated_access_token(bundle["iam_credentials"], target_email, lifetime_seconds=60)
        res.pop("_token", None)
        res.pop("expire_time", None)
        return _as_probe_result(res)

    return ProbeResult("UNKNOWN", f"Unsupported GCP probe kind '{kind}'.", source="gcp-live")
