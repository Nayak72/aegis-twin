from datetime import datetime, timezone

from app.core.changes import apply_ops
from app.schemas import ChangeOp, RoleSession


def scenario_ops(lab, n):
    import json
    from pathlib import Path

    sc = json.loads((Path(__file__).resolve().parents[2] / "data" / "fixtures" / f"scenario_{n}.json").read_text())
    return [ChangeOp(**lab.render(o)) for o in sc["setup_operations"]]


def scenario_env(env, lab, n):
    return apply_ops(env, scenario_ops(lab, n))


def session(role="lab-analytics-role", user="lab-reports-user", issued=None):
    return RoleSession(id="sess1", role_id=role, issued_to=user, issued_at=issued or datetime(2026, 1, 1, tzinfo=timezone.utc))


class _RT:
    def __init__(self, lab):
        self.lab = lab


def normalized_dataset(lab, dataset):
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import normalize
    from app.services.scenario_service import render_dataset

    records, _ = render_dataset(_RT(lab), dataset)
    return [normalize(r, lab, utcnow(), "fixture") for r in records]
