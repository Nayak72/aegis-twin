"""Configure AegisTwin `.env` for Fixture (offline) or Live Firebase Spark mode.

Usage:
    python scripts/configure_firebase.py --mode fixture
    python scripts/configure_firebase.py --mode firebase [--dry-run]
"""
from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import sys

from dotenv import dotenv_values

REPO_ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    ap = argparse.ArgumentParser(description="Switch AegisTwin runtime configuration between Fixture and Live Firebase.")
    ap.add_argument("--mode", choices=("fixture", "firebase"), required=True)
    ap.add_argument("--dry-run", action="store_true", help="Enable fail-closed AEGIS_DRY_RUN=true in Live Firebase mode.")
    args = ap.parse_args()

    target = REPO_ROOT / ".env"
    if args.mode == "fixture":
        shutil.copyfile(REPO_ROOT / ".env.fixture.example", target)
        print("Configured .env for Fixture mode (completely offline, SQLite: aegistwin_fixture_firebase.db).")
        return 0

    local_cfg = REPO_ROOT / ".env.firebase.local"
    if not local_cfg.exists():
        print("Missing .env.firebase.local. Run `backend\\.venv\\Scripts\\python.exe scripts\\setup_firebase.py` first.")
        return 1

    vals = dict(dotenv_values(local_cfg))
    vals["AEGIS_MODE"] = "firebase"
    vals["AEGIS_DRY_RUN"] = "true" if args.dry_run else "false"
    lines = ["# Active AegisTwin Firebase Spark configuration (copy from .env.firebase.local)."]
    for k, v in vals.items():
        if v is not None:
            lines.append(f"{k}={v}")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(
        f"Configured .env for Live Firebase Spark ({vals.get('FIREBASE_PROJECT_ID')}, "
        f"AEGIS_DRY_RUN={vals['AEGIS_DRY_RUN']}, DB={vals.get('DATABASE_URL')})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
