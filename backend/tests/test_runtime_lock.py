"""Background discovery (drift check) must not hold the workflow lock or overwrite newer state."""
import threading
from types import SimpleNamespace

from app.services.runtime import Runtime


class SlowAdapter:
    def __init__(self):
        self.lab = None
        self.started = threading.Event()
        self.release = threading.Event()
        self.calls = 0

    def discover(self):
        self.calls += 1
        n = self.calls
        if n == 1:  # the background discovery: block until released
            self.started.set()
            self.release.wait(5)
        return SimpleNamespace(scps=[1], warnings=[], tag=f"env{n}")


def _runtime(adapter):
    return Runtime(SimpleNamespace(is_fixture=True), adapter)


def test_background_discovery_does_not_hold_lock():
    ad = SlowAdapter()
    rt = _runtime(ad)
    t = threading.Thread(target=rt.environment_unlocked)
    t.start()
    assert ad.started.wait(5)
    got = rt.lock.acquire(timeout=1)  # a workflow can take the lock while discovery is in flight
    assert got
    rt.lock.release()
    ad.release.set()
    t.join(5)
    assert rt._env.tag == "env1"


def test_background_discovery_never_overwrites_newer_environment():
    ad = SlowAdapter()
    rt = _runtime(ad)
    t = threading.Thread(target=rt.environment_unlocked)
    t.start()
    assert ad.started.wait(5)
    newer = rt.environment(fresh=True)  # a workflow refreshes while the background read is in flight
    ad.release.set()
    t.join(5)
    assert newer.tag == "env2"
    assert rt._env.tag == "env2"  # the stale background result was not cached
