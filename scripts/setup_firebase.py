"""Idempotent Firebase Spark laboratory provisioning & baseline initialization utility.

Usage:
    backend\\.venv\\Scripts\\python.exe scripts\\setup_firebase.py [--yes] [--project-id aegistwin-firebase-lab]

Security & Scope:
- Never enables Cloud Billing or upgrades Firebase to Blaze.
- Never creates public access rules or overwrites unrelated Firebase Auth users/collections.
- Stores synthetic user passwords and local operator secret only in `.env.firebase.local` (git-ignored).
- Never prints passwords, access tokens, ID tokens, or ADC credentials.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import sys

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

from dotenv import dotenv_values

from app.adapters.firebase_auth import (
    FIREBASE_MGMT_BASE,
    FIRESTORE_BASE,
    admin_session,
    ensure_synthetic_user,
    validate_operator,
)
from app.adapters.firebase_discovery import encode_firestore_value, list_firestore_docs_map_admin
from app.adapters.firebase_remediation import _deploy_ruleset_from_file, _patch_firestore_doc
from app.config import Settings, load_settings, resolve_database_url
from app.core.lab_model import IDENTITY_IDS, approved_identities_baseline, firebase_lab_map, sample_data
from app.database import init_engine


def _resolve_web_api_key(sess, project_id: str, existing_key: str) -> str:
    if existing_key:
        return existing_key
    resp = sess.get(f"{FIREBASE_MGMT_BASE}/projects/{project_id}/webApps", timeout=10)
    if resp.status_code != 200:
        raise RuntimeError(f"Could not list Firebase Web Apps for {project_id} (HTTP {resp.status_code}).")
    apps = resp.json().get("apps") or []
    if not apps:
        raise RuntimeError(f"No registered Firebase Web App found in project {project_id}.")
    app_name = apps[0]["name"]
    cfg_resp = sess.get(f"{FIREBASE_MGMT_BASE}/{app_name}/config", timeout=10)
    if cfg_resp.status_code != 200:
        raise RuntimeError(f"Could not read Firebase Web App config (HTTP {cfg_resp.status_code}).")
    api_key = str(cfg_resp.json().get("apiKey") or "")
    if not api_key:
        raise RuntimeError("Firebase Web App config returned empty apiKey.")
    return api_key


def _write_env_file(path: Path, values: dict[str, str]) -> None:
    lines = [
        "# Auto-generated local Firebase Spark configuration (never commit to git).",
        f"# Generated at {datetime.now(timezone.utc).isoformat()}",
    ]
    for k, v in values.items():
        lines.append(f"{k}={v}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Initialize AegisTwin Firebase Spark lab baseline.")
    ap.add_argument("--project-id", default="aegistwin-firebase-lab")
    ap.add_argument("--yes", action="store_true", help="Proceed non-interactively after inspecting scope.")
    args = ap.parse_args()

    local_env_path = REPO_ROOT / ".env.firebase.local"
    existing_local = dict(dotenv_values(local_env_path)) if local_env_path.exists() else {}

    # Seed settings object for discovery/API access
    base_settings = load_settings()
    pid = args.project_id or base_settings.firebase_project_id or "aegistwin-firebase-lab"
    api_key_candidate = (
        existing_local.get("FIREBASE_WEB_API_KEY")
        or existing_local.get("FIREBASE_API_KEY")
        or base_settings.firebase_web_api_key
    )
    db_candidate = (
        existing_local.get("FIREBASE_FIRESTORE_DATABASE")
        or existing_local.get("FIREBASE_DATABASE_ID")
        or base_settings.firestore_database
        or "(default)"
    )
    tmp_settings = Settings(
        mode="firebase",
        firebase_project_id=pid,
        firebase_project_number=base_settings.firebase_project_number or "501620472082",
        firebase_web_api_key=api_key_candidate,
        firebase_auth_domain=f"{pid}.firebaseapp.com",
        firestore_database=db_candidate,
        spark_billing_confirmed=str(existing_local.get("FIREBASE_SPARK_BILLING_CONFIRMED") or "").lower() in {"1", "true", "yes"},
    )
    sess = admin_session(tmp_settings)
    api_key = _resolve_web_api_key(sess, pid, tmp_settings.firebase_web_api_key)
    tmp_settings.firebase_web_api_key = api_key

    lab = firebase_lab_map(tmp_settings)
    check = validate_operator(tmp_settings, lab)
    if check.get("status") != "PASS":
        print(f"ERROR: Firebase Spark check failed: {check.get('detail')}")
        return 1

    rules_file = REPO_ROOT / "firestore.rules"
    if not rules_file.exists():
        print(f"ERROR: Missing {rules_file}")
        return 1

    data = sample_data()
    customers = data.get("customers") or []
    sens_docs = data.get("sensitive_documents") or {}
    rep_docs = data.get("reporting_assets") or {}

    print("\n=== AegisTwin Firebase Spark Provisioning Scope ===")
    print(f"Project ID       : {pid} (#{check.get('project_number')})")
    print(f"Plan / Billing   : {check.get('plan', 'spark').upper()} (billing_status={check.get('billing_status')}, billing_enabled={check.get('billing_enabled')})")
    print(f"Firestore DB     : {tmp_settings.firestore_database} ({check.get('database_edition')}, freeTier={check.get('free_tier')}, location={check.get('location')})")
    print(f"ADC Operator     : {check.get('principal')}")
    print(f"Synthetic Users  : {', '.join(lab.identity_email(i) for i in IDENTITY_IDS)}")
    print(f"Firestore Seeds  : reporting_assets={len(rep_docs)}, customer_records={len(customers)}, sensitive_documents={len(sens_docs)}")
    print("Control Docs     : lab_users/*, lab_entitlements/*, session_controls/*, lab_configuration/document_service_policy")
    print(f"Security Rules   : {rules_file.name} (deterministic default-deny; admin collections unreadable/unwritable by clients)")
    print("Existing users/collections outside AegisTwin synthetic IDs remain untouched.\n")

    if not args.yes:
        ans = input("Type APPLY to provision these synthetic users, collections, and baseline rules: ").strip()
        if ans != "APPLY":
            print("Aborted cleanly; no cloud changes made.")
            return 0

    # Generate or reuse unique strong local passwords for each synthetic user
    pw_vars = {
        "controller": ("FIREBASE_CONTROLLER_PASSWORD", "FIREBASE_SYNTHETIC_CONTROLLER_PASSWORD"),
        "reports": ("FIREBASE_REPORTS_PASSWORD", "FIREBASE_SYNTHETIC_REPORTS_PASSWORD"),
        "document": ("FIREBASE_DOCUMENT_PASSWORD", "FIREBASE_SYNTHETIC_DOCUMENT_PASSWORD"),
        "analytics": ("FIREBASE_ANALYTICS_PASSWORD", "FIREBASE_SYNTHETIC_ANALYTICS_PASSWORD"),
        "document-caller": ("FIREBASE_DOCUMENT_CALLER_PASSWORD", "FIREBASE_SYNTHETIC_DOCUMENT_CALLER_PASSWORD"),
    }
    passwords: dict[str, str] = {}
    for lid, (primary_var, legacy_var) in pw_vars.items():
        pw = str(existing_local.get(primary_var) or existing_local.get(legacy_var) or "").strip()
        if not pw:
            pw = "Ag!" + secrets.token_urlsafe(18)
        passwords[lid] = pw

    operator_secret = str(existing_local.get("AEGIS_OPERATOR_SECRET") or "").strip() or ("op-" + secrets.token_urlsafe(24))

    # 1. Deploy approved default-deny firestore.rules
    ruleset_name = _deploy_ruleset_from_file(sess, pid, rules_file)
    print(f"[1/4] Security Rules verified/deployed: {ruleset_name}")

    # 2. Provision synthetic Firebase Auth identities + lab_users / lab_entitlements / session_controls
    approved = approved_identities_baseline(lab)
    db = tmp_settings.firestore_database
    now_iso = datetime.now(timezone.utc).isoformat()
    provisioned_uids: dict[str, str] = {}
    existing_lab_users = list_firestore_docs_map_admin(sess, pid, db, "lab_users", page_size=25)
    uid_by_lid = {
        str(doc.get("logical_id")): doc_uid
        for doc_uid, doc in existing_lab_users.items()
        if isinstance(doc, dict) and doc.get("logical_id")
    }

    for lid in IDENTITY_IDS:
        info = lab.identities[lid]
        base = approved[lid]
        user = ensure_synthetic_user(
            tmp_settings,
            email=info["email"],
            password=passwords[lid],
            display_name=info["name"],
            custom_claims=base["custom_claims"],
            disabled=bool(base["disabled"]),
            expected_lab_uid=uid_by_lid.get(lid),
        )
        uid = user["uid"]
        provisioned_uids[lid] = uid

        _patch_firestore_doc(
            sess,
            pid,
            db,
            "lab_users",
            uid,
            {
                "logical_id": lid,
                "name": info["name"],
                "email": info["email"],
                "protected": bool(info["protected"]),
                "custom_claims": base["custom_claims"],
                "updated_at": now_iso,
            },
        )
        _patch_firestore_doc(
            sess,
            pid,
            db,
            "lab_entitlements",
            uid,
            {
                "logical_id": lid,
                "email": info["email"],
                "allowed_collections": list(base["allowed_collections"]),
                "document_service_invoke": bool(base["document_service_invoke"]),
                "disabled": bool(base["disabled"]),
                "updated_at": now_iso,
            },
        )
        _patch_firestore_doc(
            sess,
            pid,
            db,
            "session_controls",
            uid,
            {
                "logical_id": lid,
                "disabled": bool(base["disabled"]),
                "min_auth_time": 0,
                "block_elevated_claims": False,
                "updated_at": now_iso,
            },
        )
    print(f"[2/4] Provisioned {len(provisioned_uids)} synthetic Firebase Auth identities and baseline entitlements.")

    # 3. Seed synthetic Firestore datasets + lab_configuration
    _patch_firestore_doc(
        sess,
        pid,
        db,
        "lab_configuration",
        "document_service_policy",
        {
            "require_firebase_id_token": True,
            "allowed_roles": ["document_caller"],
            "required_scope": "document_service:invoke",
            "revoked_before_by_uid": {},
            "runtime_identity": "document",
            "updated_at": now_iso,
        },
    )
    _patch_firestore_doc(
        sess,
        pid,
        db,
        "lab_configuration",
        "baseline_manifest",
        {
            "version": "firebase-spark-v1",
            "project_id": pid,
            "plan": "spark",
            "initialized_at": now_iso,
        },
    )
    for c in customers:
        _patch_firestore_doc(sess, pid, db, "customer_records", c["customer_id"], dict(c))
    for doc_id, payload in sens_docs.items():
        _patch_firestore_doc(sess, pid, db, "sensitive_documents", doc_id, dict(payload))
    for doc_id, payload in rep_docs.items():
        _patch_firestore_doc(sess, pid, db, "reporting_assets", doc_id, dict(payload))
    print(f"[3/4] Seeded synthetic Firestore documents ({len(customers)} customers, {len(sens_docs)} sensitive docs, {len(rep_docs)} reports).")

    # 4. Write `.env.firebase.local` using canonical variable names and initialize SQLite database
    env_map = {
        "APP_NAME": "AegisTwin",
        "AEGIS_MODE": "firebase",
        "AEGIS_DRY_RUN": "false",
        "REQUIRE_HUMAN_APPROVAL": "true",
        "FIREBASE_PROJECT_ID": pid,
        "FIREBASE_PROJECT_NUMBER": str(check.get("project_number") or "501620472082"),
        "FIREBASE_WEB_API_KEY": api_key,
        "FIREBASE_AUTH_DOMAIN": f"{pid}.firebaseapp.com",
        "FIREBASE_FIRESTORE_DATABASE": db,
        "FIREBASE_REGION": str(check.get("location") or "us-central1"),
        "FIREBASE_PRICING_PLAN": "spark",
        "FIREBASE_SPARK_BILLING_CONFIRMED": "true" if (check.get("billing_status") == "disabled" or tmp_settings.spark_billing_confirmed or check.get("free_tier")) else "false",
        "FIREBASE_CONTROLLER_EMAIL": lab.identity_email("controller"),
        "FIREBASE_REPORTS_EMAIL": lab.identity_email("reports"),
        "FIREBASE_DOCUMENT_EMAIL": lab.identity_email("document"),
        "FIREBASE_ANALYTICS_EMAIL": lab.identity_email("analytics"),
        "FIREBASE_DOCUMENT_CALLER_EMAIL": lab.identity_email("document-caller"),
        "FIREBASE_CONTROLLER_PASSWORD": passwords["controller"],
        "FIREBASE_REPORTS_PASSWORD": passwords["reports"],
        "FIREBASE_DOCUMENT_PASSWORD": passwords["document"],
        "FIREBASE_ANALYTICS_PASSWORD": passwords["analytics"],
        "FIREBASE_DOCUMENT_CALLER_PASSWORD": passwords["document-caller"],
        "AEGIS_OPERATOR_SECRET": operator_secret,
        "DATABASE_URL": "sqlite:///./aegistwin_live_firebase.db",
        "BACKEND_HOST": "127.0.0.1",
        "BACKEND_PORT": "8000",
        "FRONTEND_URL": "http://localhost:5173",
        "LOCAL_DOCUMENT_SERVICE_URL": "http://127.0.0.1:8000/document-service",
    }
    _write_env_file(local_env_path, env_map)

    init_engine(
        resolve_database_url(env_map["DATABASE_URL"], "firebase"),
        environment_id=f"firebase:{pid}",
        mode="firebase",
        region=env_map["FIREBASE_REGION"],
    )
    print(f"[4/4] Initialized SQLite database and wrote local secret configuration to {local_env_path.name}.")
    print("NOTE: Synthetic passwords and AEGIS_OPERATOR_SECRET are stored only inside .env.firebase.local (never printed here).")
    print("Setup complete. Run `backend\\.venv\\Scripts\\python.exe scripts\\configure_firebase.py --mode firebase` or `.\\start.ps1 -Mode firebase` to launch.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
