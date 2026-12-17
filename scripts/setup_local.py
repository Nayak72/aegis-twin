"""One-time local setup: Python venv + backend deps, npm deps, and offline Fixture .env.

Usage: python scripts/setup_local.py
No Firebase credentials are required for Fixture mode.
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
        shutil.copy(ROOT / ".env.fixture.example", env)
        print("created .env from .env.fixture.example (offline Fixture mode)")
    print("\nDone.")
    print("Windows startup:  .\\start.ps1 -Mode fixture")
    print("For Live Firebase Spark:  backend\\.venv\\Scripts\\python.exe scripts\\setup_firebase.py")
    print("                          .\\start.ps1 -Mode firebase")


if __name__ == "__main__":
    main()
