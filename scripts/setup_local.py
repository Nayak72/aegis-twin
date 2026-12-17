"""One-time local setup: Python venv + backend deps, npm deps, .env from .env.example.

Usage: python scripts/setup_local.py
No GCP credentials are needed or read for Fixture mode.
"""
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENV = ROOT / "backend" / ".venv"
PY = VENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")


def run(cmd, cwd=ROOT):
    print("+", " ".join(str(c) for c in cmd))
    subprocess.check_call(cmd, cwd=cwd, shell=sys.platform == "win32" and cmd[0] == "npm")


def main():
    if sys.version_info < (3, 11):
        sys.exit("Python 3.11+ is required")
    if not VENV.exists():
        run([sys.executable, "-m", "venv", str(VENV)])
    run([str(PY), "-m", "pip", "install", "-r", str(ROOT / "backend" / "requirements.txt")])
    if shutil.which("npm"):
        run(["npm", "install"], cwd=ROOT / "frontend")
    else:
        print("npm not found - install Node.js 20+ to run the dashboard")
    env = ROOT / ".env"
    if not env.exists():
        shutil.copy(ROOT / ".env.example", env)
        print("created .env from .env.example (fixture mode, dry-run)")
    print("\nDone. Start the backend:  backend/.venv/Scripts/python -m uvicorn app.main:app --app-dir backend --port 8000")
    print("Start the frontend:      npm --prefix frontend run dev   ->  http://localhost:5173")


if __name__ == "__main__":
    main()
