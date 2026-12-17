"""Provider-neutral controlled scenario activity execution for the AegisTwin GCP laboratory."""
from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone

from lab.service_checks import (
    firestore_get_customer,
    gcs_get_object,
    generate_impersonated_access_token,
    invoke_cloud_run,
)


def run_activity(
    activity: list[dict],
    clients: dict,
    names: dict,
    sa_emails: dict,
    *,
    retries: int = 30,
    wait: float = 4.0,
    max_calls: int = 40,
) -> dict:
    """Execute bounded controlled scenario activity against designated synthetic lab resources.

    Returns {"results": [...], "issued_sessions": [...]} where raw bearer tokens stay strictly
    in memory inside the adapter/caller and are never persisted to the database.
    """
    results: list[dict] = []
    issued: list[dict] = []
    call_count = 0

    for step in activity:
        actor = step["identity"]
        bundle = clients.get(actor)
        if bundle is None:
            results.append({"step": step["call"], "outcome": "NO_TEST_CREDENTIALS", "detail": f"missing test client for {actor}"})
            continue

        call_kind = step["call"]
        if call_kind == "gcs_get_object":
            for key in step.get("keys", []):
                if call_count >= max_calls:
                    break
                call_count += 1
                cid = f"corr-{uuid.uuid4().hex[:10]}"
                res = _retry(lambda k=key: gcs_get_object(bundle["storage"], names[step["resource"]], k), retries, wait)
                results.append({"step": f"storage.objects.get {key}", "request_id": cid, "event_name": "storage.objects.get", **res})

        elif call_kind == "cloud_run_invoke":
            url = names.get("document-service-url", "")
            for cust in step.get("customer_ids", []):
                if call_count >= max_calls:
                    break
                call_count += 1
                cid = f"corr-{uuid.uuid4().hex[:10]}"
                res = _retry(
                    lambda c=cust, req=cid: invoke_cloud_run(bundle["run_http"], url, c, correlation_id=req),
                    retries,
                    wait,
                )
                results.append({"step": f"run.routes.invoke {cust}", "request_id": cid, "event_name": "run.routes.invoke", **res})

        elif call_kind == "impersonate_then_firestore_get":
            target_sa = step["target_sa"]
            target_email = sa_emails[target_sa]
            res = _retry(
                lambda: generate_impersonated_access_token(bundle["iam_credentials"], target_email, lifetime_seconds=60),
                retries,
                wait,
            )
            raw_token = res.pop("_token", None)
            exp = res.pop("expire_time", None)
            req_id = f"corr-{uuid.uuid4().hex[:10]}"
            results.append({"step": f"GenerateAccessToken {target_sa}", "request_id": req_id, "event_name": "GenerateAccessToken", **res})
            if raw_token:
                from google.cloud import firestore
                from google.oauth2.credentials import Credentials

                static_creds = Credentials(token=raw_token, expiry=exp)
                fs_client = firestore.Client(project=bundle["project_id"], database=names.get("firestore-db", "(default)"), credentials=static_creds)
                issued.append(
                    {
                        "id": f"imp-{uuid.uuid4().hex[:10]}",
                        "target_service_account": target_sa,
                        "target_email": target_email,
                        "source_identity": actor,
                        "issued_at": datetime.now(timezone.utc),
                        "expires_at": exp,
                        "credentials": static_creds,
                        "firestore_client": fs_client,
                    }
                )
                for cust in step.get("customer_ids", []):
                    if call_count >= max_calls:
                        break
                    call_count += 1
                    cid = f"corr-{uuid.uuid4().hex[:10]}"
                    fs_res = firestore_get_customer(fs_client, cust)
                    results.append({"step": f"GetDocument {cust} (impersonated)", "request_id": cid, "event_name": "GetDocument", **fs_res})

    return {"results": results, "issued_sessions": issued}


def _retry(fn, retries: int, wait: float) -> dict:
    res = fn()
    for _ in range(retries):
        if res.get("outcome") != "ACCESS_DENIED":
            break
        time.sleep(wait)
        res = fn()
    return res
