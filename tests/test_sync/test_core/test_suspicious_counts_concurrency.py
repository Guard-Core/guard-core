import threading
from unittest.mock import MagicMock

from guard_core.models import SyncSecurityConfig
from guard_core.sync.core.checks.helpers import _increment_suspicious_counts
from tests.bounded_threads import BARRIER_TIMEOUT_S, BoundedWorkers


def _middleware(cap: int = 10_000) -> MagicMock:
    mw = MagicMock()
    mw.config = SyncSecurityConfig(enable_redis=False, ban_counters_max_tracked_ips=cap)
    return mw


def test_concurrent_threads_do_not_raise_or_lose_counts() -> None:
    mw = _middleware()
    mw.suspicious_request_counts = {}
    errors: list[Exception] = []
    n_threads = 32
    barrier = threading.Barrier(n_threads, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(barrier)

    def worker(n: int) -> None:
        barrier.wait(BARRIER_TIMEOUT_S)
        try:
            for i in range(20):
                _increment_suspicious_counts(mw, f"thread{n}-ip{i}", "ip_blocked")
        except Exception as e:
            errors.append(e)

    threads = [
        threading.Thread(target=bounded.guard(worker), args=(n,))
        for n in range(n_threads)
    ]
    for t in threads:
        t.start()
    bounded.join(threads)

    assert errors == []
    assert len(mw.suspicious_request_counts) == n_threads * 20
    assert all(
        counts == {"ip_blocked": 1} for counts in mw.suspicious_request_counts.values()
    )


def test_concurrent_threads_incrementing_the_same_ip_sum_correctly() -> None:
    mw = _middleware()
    mw.suspicious_request_counts = {}
    n_threads = 16
    barrier = threading.Barrier(n_threads, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(barrier)

    def worker() -> None:
        barrier.wait(BARRIER_TIMEOUT_S)
        for _ in range(50):
            _increment_suspicious_counts(mw, "shared-ip", "ip_blocked")

    threads = [threading.Thread(target=bounded.guard(worker)) for _ in range(n_threads)]
    for t in threads:
        t.start()
    bounded.join(threads)

    assert mw.suspicious_request_counts["shared-ip"] == {"ip_blocked": n_threads * 50}


def test_capacity_eviction_under_concurrent_threads_stays_within_cap() -> None:
    mw = _middleware(cap=50)
    mw.suspicious_request_counts = {f"seed-{i}": {"x": 1} for i in range(50)}
    errors: list[Exception] = []
    n_threads = 32
    barrier = threading.Barrier(n_threads, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(barrier)

    def worker(n: int) -> None:
        barrier.wait(BARRIER_TIMEOUT_S)
        try:
            for i in range(500):
                _increment_suspicious_counts(mw, f"thread{n}-ip{i}", "ip_blocked")
        except Exception as e:
            errors.append(e)

    threads = [
        threading.Thread(target=bounded.guard(worker), args=(n,))
        for n in range(n_threads)
    ]
    for t in threads:
        t.start()
    bounded.join(threads)

    assert errors == []
    assert len(mw.suspicious_request_counts) <= 50
