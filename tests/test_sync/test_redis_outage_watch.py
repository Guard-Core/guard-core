import threading

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers._redis_outage_watch import OutageWatch
from tests.bounded_threads import BARRIER_TIMEOUT_S, BoundedWorkers


def test_an_outage_opens_once_and_ends_once_for_one_app() -> None:
    watch = OutageWatch("pin")
    config = SyncSecurityConfig()

    assert watch.ended(config) is False
    assert [watch.opened(config) for _ in range(5)] == [
        True,
        False,
        False,
        False,
        False,
    ]
    assert [watch.ended(config) for _ in range(3)] == [True, False, False]
    assert watch.opened(config) is True


def test_5001_flaps_open_and_end_each_outage_once_and_leave_none_listed() -> None:
    watch = OutageWatch("flaps")
    config = SyncSecurityConfig()

    results = [(watch.opened(config), watch.ended(config)) for _ in range(5001)]

    assert results == [(True, True)] * 5001
    assert watch.outages == 0


def test_one_apps_outage_is_not_another_apps() -> None:
    watch = OutageWatch("pin-apps")
    first, second = SyncSecurityConfig(), SyncSecurityConfig()

    assert watch.opened(first) is True
    assert watch.opened(second) is True
    assert watch.ended(first) is True
    assert watch.ended(second) is True


def test_concurrent_failures_open_one_outage_and_concurrent_successes_end_it() -> None:
    watch = OutageWatch("pin-threads")
    config = SyncSecurityConfig()
    start = threading.Barrier(16, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(start)
    opened: list[bool] = []
    ended: list[bool] = []

    def fail() -> None:
        start.wait(BARRIER_TIMEOUT_S)
        opened.append(watch.opened(config))

    def succeed() -> None:
        start.wait(BARRIER_TIMEOUT_S)
        ended.append(watch.ended(config))

    for target, seen in ((fail, opened), (succeed, ended)):
        threads = [threading.Thread(target=bounded.guard(target)) for _ in range(16)]
        for thread in threads:
            thread.start()
        bounded.join(threads)
        assert seen.count(True) == 1
        start.reset()
