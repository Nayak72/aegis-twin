"""Preview and (after explicit confirmation) execute an approved lab reset via the running backend.

Usage: python scripts/reset_lab.py [--api http://127.0.0.1:8000] [--keep-sa-disabled] [--coordinate-workflow]
Incident history is preserved. Zero-operation resets still run baseline verification, archival, and auth cleanup.
"""
from __future__ import annotations

import argparse
import getpass
import http.cookiejar
import json
import os
import urllib.request
import uuid


def _build_opener():
    jar = http.cookiejar.CookieJar()
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def call(opener, api: str, path: str, body: dict | None = None, *, csrf: str | None = None):
    headers = {"Content-Type": "application/json", "X-AegisTwin-Client": "reset-script"}
    if os.environ.get("AEGIS_API_TOKEN"):
        headers["Authorization"] = f"Bearer {os.environ['AEGIS_API_TOKEN']}"
    if csrf:
        headers["X-AegisTwin-CSRF"] = csrf
    data = None if body is None else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(f"{api}{path}", data=data, headers=headers, method="POST" if body is not None else "GET")
    with opener.open(req) as r:
        return json.loads(r.read())


def execute_cli_reset(opener, api: str, *, reenable_sas: bool, coordinate_workflow: bool = False,
                      approved_by: str | None = None, secret: str | None = None, auto_confirm: bool = False) -> dict | None:
    preview = call(opener, api, "/api/lab/reset/preview", {"reenable_service_accounts": reenable_sas})
    print(f"mode={preview['mode']} dry_run_blocked={preview.get('dry_run_blocked', preview.get('dry_run'))}")
    if preview.get("dry_run_blocked"):
        print("Reset blocked: AEGIS_DRY_RUN=true is enabled in Live Firebase mode.")
        return None
    if preview["already_baseline"]:
        print("Lab configuration matches approved baseline (0 restoration ops); verification & archival will still execute.")
    else:
        for op in preview["operations"]:
            print(f" - {op['op']:<28} {op['target']:<20} {op.get('role') or op.get('member') or ''}  {op['description']}")
    if preview.get("requires_workflow_coordination") and not coordinate_workflow:
        print("An active workflow reserves the lab. Re-run with --coordinate-workflow to cancel & transfer cleanly.")
        return None

    name = approved_by or ("" if auto_confirm else input("Approver name (blank to cancel): ").strip())
    if not name:
        print("cancelled")
        return None
    if not auto_confirm and input("Type RESET to approve baseline verification/reset: ").strip() != "RESET":
        print("cancelled")
        return None

    csrf = None
    if preview["mode"] == "firebase":
        op_sec = secret or os.environ.get("AEGIS_OPERATOR_SECRET") or os.environ.get("AEGIS_API_TOKEN")
        if not op_sec and not auto_confirm:
            op_sec = getpass.getpass("Operator secret (AEGIS_OPERATOR_SECRET): ")
        login = call(opener, api, "/api/auth/login", {"operator_name": name, "secret": op_sec or ""})
        csrf = login.get("csrf_token")

    result = call(
        opener,
        api,
        "/api/lab/reset",
        {
            "idempotency_key": f"cli-reset-{uuid.uuid4().hex[:12]}",
            "operation_token": preview["operation_token"],
            "approved_by": name,
            "acknowledge": True,
            "reenable_service_accounts": reenable_sas,
            "coordinate_active_workflow": coordinate_workflow,
        },
        csrf=csrf,
    )
    if result.get("reset_id"):
        persisted = call(opener, api, f"/api/lab/reset/{result['reset_id']}")
        result.setdefault("outcome", persisted.get("outcome"))
    summary = {k: result.get(k) for k in ("reset_id", "status", "outcome", "baseline_verified", "active_scenario_cleared", "environment_revision")}
    print(json.dumps(summary, indent=2))
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--keep-sa-disabled", action="store_true")
    ap.add_argument("--coordinate-workflow", action="store_true")
    args = ap.parse_args()
    execute_cli_reset(_build_opener(), args.api, reenable_sas=not args.keep_sa_disabled, coordinate_workflow=args.coordinate_workflow)


if __name__ == "__main__":
    main()
