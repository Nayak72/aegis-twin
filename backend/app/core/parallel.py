"""Small, separate pools for independent live reads and verification.

A probe may wait for the local Document Service, so it must never occupy a
worker needed by a discovery read. Only submit leaf operations to these pools.
"""
from concurrent.futures import ThreadPoolExecutor, wait
from contextvars import copy_context
from typing import Callable, Iterable, TypeVar

_READS = ThreadPoolExecutor(max_workers=5, thread_name_prefix="firebase-read")
_CHECKS = ThreadPoolExecutor(max_workers=3, thread_name_prefix="firebase-check")
T = TypeVar("T")


def _ordered(pool: ThreadPoolExecutor, tasks: Iterable[Callable[[], T]]) -> list[T]:
    # Separate contexts preserve the reset quota scope without sharing DB
    # sessions. Join all work before closing an evidence window, even on error.
    futures = []
    try:
        for task in tasks:
            futures.append(pool.submit(copy_context().run, task))
    finally:
        wait(futures)
    return [job.result() for job in futures]


def independent_reads(tasks: Iterable[Callable[[], T]]) -> list[T]:
    return _ordered(_READS, tasks)


def independent_checks(tasks: Iterable[Callable[[], T]]) -> list[T]:
    return _ordered(_CHECKS, tasks)
