"""TEST-ONLY backend launcher for the Playwright browser suite (frontend/e2e).

  python backend/tests/e2e_server.py fixture <port> <frontend_url> <work_dir>
  python backend/tests/e2e_server.py aws     <port> <frontend_url> <work_dir>

fixture: the real Fixture-mode app (offline model, no AWS).
aws:     a MOCKED Live AWS app: the real FastAPI app, LabController, universal workflow, authorization gates,
         evidence gate and verification, but with the injected test adapter (ScriptedAwsWorkflowAdapter) and scripted
         CloudTrail delivery for the run's own activity requests. It never contacts AWS and results from it must
         never be reported as genuine Live AWS validation.
"""
from __future__ import annotations

import json
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

OPERATOR_SECRET = "e2e-operator-secret"  # test-only value (documented in frontend/e2e/README)


def _fixture_app(port: int, frontend_url: str, work: Path):
    from app.config import Settings
    from app.main import create_app

    s = Settings(mode="fixture", database_url=f"sqlite:///{(work / 'e2e_fixture.db').as_posix()}", runtime_dir=work / "runtime",
                 snapshot_dir=work / "snapshots", report_dir=work / "reports", fixture_dir=Settings().fixture_dir,
                 frontend_url=frontend_url, backend_port=port)
    return create_app(s)


class _Monkey:
    def setattr(self, obj, name, value):
        setattr(obj, name, value)


def _aws_app(port: int, frontend_url: str, work: Path):
    import test_phase7_mocked_aws_e2e as p7
    from app.config import Settings
    from app.main import create_app

    base = p7._aws_settings(work, evidence_timeout=60.0, evidence_poll=0.2)
    s = Settings(**{**base.__dict__, "frontend_url": frontend_url, "backend_port": port, "operator_secret": OPERATOR_SECRET,
                    "database_url": f"sqlite:///{(work / 'e2e_aws_mock.db').as_posix()}"})
    activity_log: list[dict] = []
    p7._install_mock_activity(_Monkey(), activity_log)
    app = create_app(s, adapter=p7.ScriptedAwsWorkflowAdapter(s))

    def feed_scripted_cloudtrail():
        """Deliver CloudTrail-format records for each waiting run's OWN recorded activity requests (once per run)."""
        from app.database import session_scope
        from app.models import ScenarioRunRow
        from app.services import incident_service
        from app.services.runtime import get_runtime

        fed: set[str] = set()
        nums = {"excessive_s3_access": 1, "risky_role_assumption": 2, "unauthorized_lambda_permission": 3, "abnormal_data_collection": 4}
        while True:
            time.sleep(0.4)
            try:
                rt = get_runtime()
            except RuntimeError:
                continue
            if (work / "hold_evidence").exists():  # test switch: keep runs inside WAITING_FOR_EVIDENCE
                continue
            try:
                with session_scope() as db:
                    waiting = [(r.run_id, r.scenario_id, json.loads(r.details_json or "{}").get("activity_requests") or [])
                               for r in db.query(ScenarioRunRow).filter(ScenarioRunRow.active.is_(True), ScenarioRunRow.status == "WAITING_FOR_EVIDENCE").all()]
                for run_id, sid, reqs in waiting:
                    if run_id in fed or not reqs:
                        continue
                    fed.add(run_id)
                    key = activity_log[-1]["issued_sessions"][0]["access_key_id"] if activity_log and activity_log[-1]["issued_sessions"] else None
                    incident_service.ingest_records(rt, p7._cloudtrail_records_for_run(rt, nums[sid], run_id, reqs, session_key_id=key), "live")
            except Exception as exc:  # noqa: BLE001 - test helper keeps running
                print(f"[e2e mock feeder] {type(exc).__name__}: {exc}", flush=True)

    threading.Thread(target=feed_scripted_cloudtrail, daemon=True, name="e2e-mock-cloudtrail").start()
    return app


def main() -> None:
    import uvicorn

    mode, port, frontend_url, work = sys.argv[1], int(sys.argv[2]), sys.argv[3], Path(sys.argv[4])
    work.mkdir(parents=True, exist_ok=True)
    app = _fixture_app(port, frontend_url, work) if mode == "fixture" else _aws_app(port, frontend_url, work)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
