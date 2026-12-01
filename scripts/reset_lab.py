"""Preview and (after interactive confirmation) execute an approved lab reset via the running backend.

Usage: python scripts/reset_lab.py [--api http://127.0.0.1:8000] [--keep-keys-disabled]
Incident history is preserved. In AWS mode with AEGIS_DRY_RUN=true nothing is changed.
"""
import argparse
import json
import os
import urllib.request


def _headers():
    h = {"Content-Type": "application/json", "X-AegisTwin-Client": "reset-script"}
    if os.environ.get("AEGIS_API_TOKEN"):
        h["Authorization"] = f"Bearer {os.environ['AEGIS_API_TOKEN']}"
    return h


def call(api, path, body):
    req = urllib.request.Request(f"{api}{path}", data=json.dumps(body).encode(), headers=_headers())
    with urllib.request.urlopen(req) as r:
        return json.loads(r.read())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", default="http://127.0.0.1:8000")
    ap.add_argument("--keep-keys-disabled", action="store_true")
    args = ap.parse_args()
    reactivate = not args.keep_keys_disabled
    preview = call(args.api, "/api/lab/reset/preview", {"reactivate_keys": reactivate})
    print(f"mode={preview['mode']} dry_run={preview['dry_run']}")
    if preview["already_baseline"]:
        print("Lab already matches the approved baseline.")
        return
    for op in preview["operations"]:
        print(f" - {op['op']:<24} {op['target']:<20} {op.get('policy_name') or op.get('access_key_id') or ''}  {op['description']}")
    name = input("Approver name (blank to cancel): ").strip()
    if not name or input("Type RESET to approve these exact changes: ").strip() != "RESET":
        print("cancelled")
        return
    result = call(args.api, "/api/lab/reset", {"operation_token": preview["operation_token"], "approved_by": name,
                                               "acknowledge": True, "reactivate_keys": reactivate})
    print(json.dumps({k: result[k] for k in ("status", "baseline_verified", "environment_revision")}, indent=2))


if __name__ == "__main__":
    main()
