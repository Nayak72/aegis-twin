"""Seed synthetic academic sample records into Cloud Storage and Firestore in the dedicated GCP lab.

Never uploads real or external data; reads strictly from lab/sample_data.json within size bounds.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))


def seed_gcp_lab(settings) -> dict[str, int]:
    from google.cloud import firestore, storage
    from app.adapters.gcp_auth import controller_credentials

    sample = json.loads((ROOT / "lab" / "sample_data.json").read_text(encoding="utf-8"))
    creds, _, _, _, _ = controller_credentials(settings)
    pid = settings.gcp_project_id
    gcs = storage.Client(project=pid, credentials=creds)
    fs = firestore.Client(project=pid, database=settings.firestore_database or "(default)", credentials=creds)

    uploaded = 0
    for lid, bucket_name in (("sensitive-bucket", settings.sensitive_bucket), ("report-bucket", settings.report_bucket)):
        bucket = gcs.bucket(bucket_name)
        for key, obj in (sample.get(lid) or {}).items():
            blob = bucket.blob(key)
            blob.upload_from_string(json.dumps(obj, indent=2), content_type="application/json")
            uploaded += 1

    docs = 0
    for cid, payload in (sample.get("firestore-db", {}).get("customers") or {}).items():
        fs.collection("customers").document(cid).set(payload)
        docs += 1

    return {"objects_uploaded": uploaded, "firestore_docs_seeded": docs}


def main() -> int:
    from app.config import get_settings

    settings = get_settings()
    if settings.is_fixture or not settings.gcp_project_id:
        print("Configure Live GCP (.env with AEGIS_MODE=gcp and GCP_PROJECT_ID) before seeding.")
        return 1
    out = seed_gcp_lab(settings)
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
