"""The live-monitoring cutoff must survive restarts (old CloudTrail history must not become new incidents)."""
from datetime import timedelta

from app.core.lab_model import utcnow
from app.services.event_listener import _init_not_before, _since_start
from app.services.runtime import get_runtime


def _rec(t):
    return {"eventTime": t.isoformat().replace("+00:00", "Z")}


def test_cutoff_is_recorded_once_and_reused_after_restart(client):
    rt = get_runtime()
    _init_not_before(rt)  # first start of an empty database
    first = rt.monitor_not_before
    assert first is not None
    rt.monitor_not_before = None  # simulate a backend restart (in-memory state lost)
    _init_not_before(rt)
    assert rt.monitor_not_before == first  # same cutoff, not dropped

    old, new = first - timedelta(days=1), utcnow() + timedelta(seconds=1)
    kept = _since_start(rt, [_rec(old), _rec(new)])
    assert len(kept) == 1  # yesterday's trail history is skipped after the restart too
