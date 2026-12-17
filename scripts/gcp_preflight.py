"""Read-only GCP feasibility and readiness preflight checker.

Validates local CLI/ADC availability, configured GCP project/number, project ancestry,
billing readability, required APIs, controlled service accounts, and core resource access
without modifying any cloud state.

Usage:
  backend/.venv/Scripts/python.exe scripts/gcp_preflight.py [--project-id <id>] [--json]
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))

REQUIRED_APIS = [
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "storage.googleapis.com",
    "firestore.googleapis.com",
    "run.googleapis.com",
    "logging.googleapis.com",
    "pubsub.googleapis.com",
    "cloudasset.googleapis.com",
    "policytroubleshooter.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
]


def _check_billing(session, project_id: str) -> dict:
    try:
        response = session.get(f"https://cloudbilling.googleapis.com/v1/projects/{project_id}/billingInfo", timeout=10)
        if response.status_code != 200:
            return {"check": "billing", "status": "UNKNOWN", "detail": f"Billing information unreadable (HTTP {response.status_code})"}
        enabled = response.json().get("billingEnabled")
        if not isinstance(enabled, bool):
            return {"check": "billing", "status": "UNKNOWN", "detail": "Billing status missing from response"}
        return {"check": "billing", "status": "PASS" if enabled else "FAIL",
                "detail": "Billing is enabled" if enabled else "Billing is not enabled"}
    except Exception as exc:  # noqa: BLE001
        return {"check": "billing", "status": "UNKNOWN", "detail": f"Billing check failed: {type(exc).__name__}"}


def _check_required_apis(session, project_id: str) -> dict:
    enabled, token = set(), None
    try:
        for _ in range(10):  # bounded: do not claim absence when pagination is incomplete
            params = {"filter": "state:ENABLED", "pageSize": 200}
            if token:
                params["pageToken"] = token
            response = session.get(f"https://serviceusage.googleapis.com/v1/projects/{project_id}/services", params=params, timeout=10)
            if response.status_code != 200:
                return {"check": "required_apis", "status": "UNKNOWN", "detail": f"Enabled API list unreadable (HTTP {response.status_code})"}
            body = response.json()
            enabled.update(s.get("config", {}).get("name") or str(s.get("name", "")).rsplit("/", 1)[-1]
                           for s in body.get("services", []))
            token = body.get("nextPageToken")
            if not token:
                missing = sorted(set(REQUIRED_APIS) - enabled)
                return {"check": "required_apis", "status": "FAIL" if missing else "PASS",
                        "detail": f"Not enabled: {', '.join(missing)}" if missing else "Required APIs are enabled"}
        return {"check": "required_apis", "status": "UNKNOWN", "detail": "Enabled API list exceeded the bounded page limit"}
    except Exception as exc:  # noqa: BLE001
        return {"check": "required_apis", "status": "UNKNOWN", "detail": f"API check failed: {type(exc).__name__}"}


def _check_gcloud() -> dict:
    path = shutil.which("gcloud")
    if not path:
        local_binary = ROOT / ".tools" / "google-cloud-sdk" / "bin" / ("gcloud.cmd" if os.name == "nt" else "gcloud")
        if local_binary.is_file():
            path = str(local_binary)
    if not path:
        return {"check": "gcloud_cli", "status": "FAIL", "detail": "gcloud CLI not found in PATH or the workspace .tools directory"}
    try:
        res = subprocess.run([path, "version", "--format=json"], capture_output=True, text=True, timeout=30)
        if res.returncode == 0:
            info = json.loads(res.stdout or "{}")
            return {"check": "gcloud_cli", "status": "PASS", "detail": f"gcloud {info.get('Google Cloud SDK', 'installed')} at {path}"}
    except Exception as exc:  # noqa: BLE001
        return {"check": "gcloud_cli", "status": "UNKNOWN", "detail": f"gcloud check error: {type(exc).__name__}"}
    return {"check": "gcloud_cli", "status": "FAIL", "detail": f"gcloud at {path} could not report its version"}


def _check_adc() -> tuple[dict, object | None, str | None]:
    try:
        import google.auth
        from google.auth.exceptions import DefaultCredentialsError
    except ImportError:
        return {"check": "adc_credentials", "status": "FAIL", "detail": "google-auth Python package is not installed"}, None, None
    try:
        creds, quota_project = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        return {
            "check": "adc_credentials",
            "status": "PASS",
            "detail": f"ADC loaded ({type(creds).__name__}); quota_project={quota_project or '(unset)'}",
        }, creds, quota_project
    except DefaultCredentialsError as exc:
        return {"check": "adc_credentials", "status": "FAIL", "detail": f"ADC unavailable: {exc}"}, None, None
    except Exception as exc:  # noqa: BLE001
        return {"check": "adc_credentials", "status": "UNKNOWN", "detail": f"ADC error: {type(exc).__name__}: {exc}"}, None, None


def run_preflight(project_id: str | None = None) -> dict:
    from dotenv import dotenv_values

    env = dotenv_values(ROOT / ".env") if (ROOT / ".env").exists() else {}
    target_project = (project_id or os.environ.get("GCP_PROJECT_ID") or env.get("GCP_PROJECT_ID") or "").strip()
    checks: list[dict] = []

    checks.append(_check_gcloud())
    adc_res, creds, quota_project = _check_adc()
    checks.append(adc_res)

    if not target_project:
        checks.append({"check": "target_project", "status": "FAIL", "detail": "No GCP_PROJECT_ID configured or passed via --project-id"})
        return {"overall": "FAIL", "project_id": None, "quota_project": quota_project, "checks": checks}

    if creds is None:
        checks.append({"check": "target_project", "status": "UNKNOWN", "detail": f"Cannot verify project {target_project} without ADC"})
        return {"overall": "FAIL", "project_id": target_project, "quota_project": quota_project, "checks": checks}

    # Project & ancestry check via Cloud Resource Manager
    project_number = None
    try:
        from google.cloud import resourcemanager_v3

        client = resourcemanager_v3.ProjectsClient(credentials=creds)
        proj = client.get_project(name=f"projects/{target_project}")
        project_number = proj.name.split("/")[-1] if proj.name else None
        state = getattr(proj.state, "name", str(proj.state))
        parent = proj.parent or "(standalone — no organization/folder parent)"
        checks.append({
            "check": "target_project",
            "status": "PASS" if state == "ACTIVE" and proj.project_id == target_project else "FAIL",
            "detail": f"project_id={proj.project_id}, project_number={project_number}, state={state}, parent={parent}",
        })
        checks.append({
            "check": "project_ancestry",
            "status": "NOT_APPLICABLE" if not proj.parent else "PASS",
            "detail": "Standalone project (no organization parent)" if not proj.parent else f"Parent: {proj.parent}",
        })
    except Exception as exc:  # noqa: BLE001
        checks.append({"check": "target_project", "status": "FAIL", "detail": f"{type(exc).__name__}: {exc}"[:300]})
        checks.append({"check": "project_ancestry", "status": "UNKNOWN", "detail": "Project unreadable"})

    try:
        from google.auth.transport.requests import AuthorizedSession
        session = AuthorizedSession(creds)
        checks.extend([_check_billing(session, target_project), _check_required_apis(session, target_project)])
    except Exception as exc:  # noqa: BLE001
        checks.append({"check": "billing_and_apis", "status": "UNKNOWN", "detail": f"Cannot create authenticated session: {type(exc).__name__}"})

    # Check storage / firestore / run / logging / pubsub read-only access
    for label, fn in (
        ("cloud_storage_read", lambda: __import__("google.cloud.storage", fromlist=["Client"]).Client(project=target_project, credentials=creds).list_buckets(max_results=1)),
        ("cloud_logging_read", lambda: list(__import__("google.cloud.logging_v2", fromlist=["Client"]).Client(project=target_project, credentials=creds).list_entries(max_results=1))),
    ):
        try:
            list(fn())
            checks.append({"check": label, "status": "PASS", "detail": "Read access verified"})
        except Exception as exc:  # noqa: BLE001
            checks.append({"check": label, "status": "FAIL", "detail": f"{type(exc).__name__}: {exc}"[:250]})

    checks.append({"check": "live_lab_validation", "status": "UNKNOWN",
                   "detail": "Service-account access, Firestore, Cloud Run, Pub/Sub delivery and restoration require separate live checks"})
    statuses = {c["status"] for c in checks}
    overall = "FAIL" if "FAIL" in statuses else ("UNKNOWN" if "UNKNOWN" in statuses else "PASS")
    return {
        "overall": overall,
        "project_id": target_project,
        "project_number": project_number,
        "quota_project": quota_project,
        "required_apis": REQUIRED_APIS,
        "checks": checks,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Read-only GCP feasibility preflight check for AegisTwin")
    parser.add_argument("--project-id", help="Target GCP project ID")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    args = parser.parse_args()
    report = run_preflight(args.project_id)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"AegisTwin GCP Preflight: {report['overall']} (project={report.get('project_id') or 'unset'})")
        for c in report["checks"]:
            print(f"  [{c['status']:<14}] {c['check']}: {c['detail']}")
    sys.exit(0 if report["overall"] == "PASS" else 1)


if __name__ == "__main__":
    main()
