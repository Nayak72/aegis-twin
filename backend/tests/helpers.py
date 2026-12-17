from datetime import datetime, timezone

from app.core.changes import apply_ops
from app.schemas import ChangeOp, ImpersonationSession


def scenario_ops(lab, n):
    import json
    from pathlib import Path

    sc = json.loads((Path(__file__).resolve().parents[2] / "data" / "fixtures" / f"scenario_{n}.json").read_text())
    return [ChangeOp(**lab.render(o)) for o in sc["setup_operations"]]


def scenario_env(env, lab, n):
    return apply_ops(env, scenario_ops(lab, n))


def session(target_sa="analytics", source="reports", issued=None, expires_at=None, id="sess1"):
    return ImpersonationSession(
        id=id,
        target_service_account=target_sa,
        target_email=f"aegistwin-{target_sa}@aegistwin-fx.iam.gserviceaccount.com",
        source_identity=source,
        issued_at=issued or datetime(2026, 1, 1, tzinfo=timezone.utc),
        expires_at=expires_at,
    )


class _RT:
    def __init__(self, lab):
        self.lab = lab


def normalized_dataset(lab, dataset):
    from app.core.lab_model import utcnow
    from app.core.threat_intelligence import normalize
    from app.services.scenario_service import render_dataset

    records, _ = render_dataset(_RT(lab), dataset)
    return [normalize(r, lab, utcnow(), "fixture") for r in records]
