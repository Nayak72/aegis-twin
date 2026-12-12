"""Controlled scenario activity for the isolated AWS lab.

Runs ONLY the predefined, read-only activity of a scenario definition with the
designated controlled test identity against dummy lab data. No credential
harvesting, scanning or third-party interaction. Called by the backend only
after an approved scenario preview (AWS mode, dry-run disabled).
"""
from __future__ import annotations

import time

from service_checks import classify_error, dynamodb_get, invoke_document_service, s3_get  # type: ignore


def run_activity(activity: list[dict], sessions: dict, names: dict, role_arns: dict, retries: int = 60, wait: float = 5.0) -> dict:
    """Execute scenario activity.

    retries x wait (default ~300 s) covers IAM propagation of the policy the scenario just applied: new permissions
    can take several minutes to reach every AWS endpoint (live runs saw sts:AssumeRole and s3:GetObject still denied
    after 90 s). Only retries while the response is AccessDenied, so a propagated permission returns immediately.

    sessions: {"reports": boto3.Session, "document": boto3.Session}
    Returns {"results": [...], "issued_sessions": [{"role": logical, "credentials": {...}}]} - credentials are kept
    in memory by the caller and never persisted.
    """
    results, issued = [], []
    for step in activity:
        sess = sessions.get(step["identity"])
        if sess is None:
            results.append({"step": step["call"], "outcome": "NO_TEST_CREDENTIALS"})
            continue
        if step["call"] == "s3_get_object":
            s3 = sess.client("s3")
            for key in step["keys"]:
                results.append({"step": f"GetObject {key}", **_retry(lambda: s3_get(s3, names[step["resource"]], key), retries, wait)})
        elif step["call"] == "invoke_lambda":
            lam = sess.client("lambda")
            for cid in step["customer_ids"]:
                results.append({"step": f"Invoke {cid}", **_retry(lambda: invoke_document_service(lam, names["aegis-document-service"], cid), retries, wait)})
        elif step["call"] == "assume_role_then_get_item":
            sts = sess.client("sts")
            role_arn = role_arns[step["role"]]

            def _assume():
                try:
                    r = sts.assume_role(RoleArn=role_arn, RoleSessionName="reports-session", DurationSeconds=3600)
                    return {"outcome": "ALLOWED", "detail": "AssumeRole succeeded", "_creds": r["Credentials"],
                            "request_id": r.get("ResponseMetadata", {}).get("RequestId")}
                except Exception as exc:  # noqa: BLE001 - classify once, never call AssumeRole a second time
                    outcome, detail = classify_error(exc)
                    return {"outcome": outcome, "detail": detail}
            res = _retry(_assume, retries, wait)
            creds = res.pop("_creds", None)
            results.append({"step": "AssumeRole", **res})
            if creds:
                import boto3

                role_sess = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                                          aws_session_token=creds["SessionToken"], region_name=sess.region_name)
                issued.append({"role": step["role"], "access_key_id": creds["AccessKeyId"], "session": role_sess,
                               "expiration": creds["Expiration"]})
                ddb = role_sess.client("dynamodb")
                for cid in step["customer_ids"]:
                    results.append({"step": f"GetItem {cid} (role session)", **dynamodb_get(ddb, names["aegis-customers"], cid)})
    return {"results": results, "issued_sessions": issued}


def _retry(fn, retries: int, wait: float) -> dict:
    """Retry only while a freshly granted permission may still be propagating."""
    res = fn()
    for _ in range(retries):
        if res["outcome"] != "ACCESS_DENIED":
            break
        time.sleep(wait)
        res = fn()
    return res
