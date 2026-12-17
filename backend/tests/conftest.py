import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))

from app.config import Settings  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_from_real_cloud(monkeypatch, tmp_path):
    """Tests must never see developer ADC/gcloud credentials or real GCP projects."""
    for var in (
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_CLOUD_PROJECT",
        "GCLOUD_PROJECT",
        "CLOUDSDK_CORE_PROJECT",
        "GCP_PROJECT_ID",
        "GCP_PROJECT_NUMBER",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("GOOGLE_APPLICATION_CREDENTIALS", str(tmp_path / "no-adc.json"))
    # Legacy suites drive the internal incident engine directly with replayed (scenario-less) incidents.
    monkeypatch.setenv("AEGIS_LEGACY_INCIDENT_WORKFLOW", "true")


@pytest.fixture
def settings(tmp_path):
    return Settings(
        mode="fixture",
        database_url=f"sqlite:///{(tmp_path / 'test.db').as_posix()}",
        runtime_dir=tmp_path / "runtime",
        snapshot_dir=tmp_path / "snapshots",
        report_dir=tmp_path / "reports",
        fixture_dir=ROOT / "data" / "fixtures",
    )


@pytest.fixture
def client(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app

    with TestClient(create_app(settings), headers={"X-AegisTwin-Client": "tests"}) as c:
        yield c


@pytest.fixture
def fixture_env():
    import json

    from app.core.lab_model import fixture_lab_map
    from app.schemas import Environment

    fx = ROOT / "data" / "fixtures"
    lab = fixture_lab_map(fx)
    env = Environment(**json.loads((fx / "baseline.json").read_text())["environment"])
    return env, lab


def run_full_workflow(client, scenario_id, approver="tester"):
    """Scenario -> detection -> analyze -> simulate -> approve recommended -> remediate -> verify -> report."""
    run = client.post(f"/api/scenarios/{scenario_id}/run").json()
    assert run["incidents_created"], run
    iid = run["incidents_created"][0]
    a = client.post(f"/api/incidents/{iid}/analyze")
    assert a.status_code == 200, a.text
    s = client.post(f"/api/incidents/{iid}/simulate").json()
    rec = s["recommendation"]["strategy_id"]
    ap = client.post(f"/api/incidents/{iid}/approve", json={"strategy_id": rec, "approved_by": approver, "acknowledge": True})
    assert ap.status_code == 200, ap.text
    ap = ap.json()
    ex = client.post(f"/api/incidents/{iid}/remediate", json={"action_id": ap["id"], "approval_token": ap["approval_token"]})
    assert ex.status_code == 200, ex.text
    v = client.post(f"/api/incidents/{iid}/verify", json={})
    assert v.status_code == 200, v.text
    rep = client.get(f"/api/incidents/{iid}/report")
    assert rep.status_code == 200
    return {
        "incident_id": iid,
        "run": run,
        "analysis": a.json(),
        "simulation": s,
        "approval": ap,
        "execution": ex.json(),
        "verification": v.json(),
        "report": rep.json(),
    }


def reset_lab(client):
    p = client.post("/api/lab/reset/preview", json={}).json()
    r = client.post("/api/lab/reset", json={"operation_token": p["operation_token"], "approved_by": "tester", "acknowledge": True})
    assert r.status_code == 200, r.text
    return r.json()
