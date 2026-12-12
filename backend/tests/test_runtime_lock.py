"""Background discovery (drift check) must not hold the workflow lock or overwrite newer state."""
import threading
from types import SimpleNamespace

import pytest

from app.errors import ServiceError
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


def test_workflow_lease_blocks_mutations_without_holding_operation_or_cache_lock():
    rt = _runtime(SlowAdapter())
    entered, release = threading.Event(), threading.Event()
    def worker():
        with rt.workflow_ownership("workflow-1"):
            with rt.exclusive("stage-one"):
                pass
            entered.set()
            assert release.wait(5)
            with rt.exclusive("stage-two"):
                pass
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert entered.wait(3)
        assert rt._op_lock.acquire(timeout=1)  # evidence waits do not hold the operation lock
        rt._op_lock.release()
        assert rt.lock.acquire(timeout=1)  # ingestion/cache work stays available
        rt.lock.release()
        with pytest.raises(ServiceError) as error:
            with rt.exclusive("other-mutation"):
                pass
        assert error.value.code == "workflow_in_progress"
    finally:
        release.set()
        thread.join(5)
    assert not thread.is_alive()
    with rt.exclusive("after-workflow"):
        pass


def test_workflow_lease_is_reentrant_and_released_after_exception():
    rt = _runtime(SlowAdapter())
    with pytest.raises(RuntimeError, match="injected"):
        with rt.workflow_ownership("workflow-1"):
            with rt.workflow_ownership("workflow-1"):
                with pytest.raises(ServiceError):
                    with rt.workflow_ownership("different-workflow"):
                        pass
                raise RuntimeError("injected")
    assert rt.current_workflow is None
    with rt.workflow_ownership("workflow-2"):
        with rt.exclusive("next-operation"):
            pass


def test_reserved_workflow_has_no_gap_before_worker_adopts():
    rt = _runtime(SlowAdapter())
    with rt.exclusive("start"):
        rt.reserve_workflow("reserved-workflow")
    with pytest.raises(ServiceError) as error:
        with rt.exclusive("intervening-mutation"):
            pass
    assert error.value.code == "workflow_in_progress"
    with pytest.raises(ServiceError):
        with rt.workflow_ownership("wrong-workflow", adopt_reserved=True):
            pass
    adopted, release = threading.Event(), threading.Event()
    def worker():
        with rt.workflow_ownership("reserved-workflow", adopt_reserved=True):
            adopted.set()
            assert release.wait(5)
    thread = threading.Thread(target=worker)
    thread.start()
    try:
        assert adopted.wait(3)
        with pytest.raises(ServiceError):
            with rt.exclusive("other-mutation"):
                pass
        rt.cancel_workflow_reservation("reserved-workflow")  # cannot revoke a claimed lease
        assert rt.current_workflow["workflow_id"] == "reserved-workflow"
    finally:
        release.set()
        thread.join(5)
    with rt.exclusive("after-workflow"):
        pass


def test_unclaimed_reservation_can_be_cancelled():
    rt = _runtime(SlowAdapter())
    with rt.exclusive("start"):
        rt.reserve_workflow("reserved-workflow")
    rt.cancel_workflow_reservation("reserved-workflow")
    with rt.exclusive("after-cancel"):
        pass
