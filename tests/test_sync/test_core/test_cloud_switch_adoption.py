import logging
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.models import SyncSecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.core.checks.factory import build_default_pipeline
from guard_core.sync.core.checks.pipeline import SecurityCheckPipeline
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.decorators import SecurityDecorator
from guard_core.sync.handlers import cloud_handler as cloud_module
from guard_core.sync.handlers.cloud_handler import CloudManager, cloud_handler_for
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.sync.testing import OfflineCloudIpStore
from tests.test_sync.conftest import SyncMockGuardRequest
from tests.test_sync.test_core.conftest import build_middleware

CLIENT = "198.51.100.7"
BLOCKING = [f"{CLIENT}/32"]


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> Iterator[None]:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    yield
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()


class SlowStore(OfflineCloudIpStore):
    def __init__(self, ranges: list[str], delay: float) -> None:
        super().__init__(ranges)
        self.delay = delay
        self.gets = 0

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        time.sleep(self.delay)
        return super().get(provider)


class NeverAnswersStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0
        self.release = threading.Event()

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        self.release.wait()
        return super().get(provider)


class RaisesOnceStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        if self.gets == 1:
            raise ConnectionError("store unreachable")
        return super().get(provider)


class NoSnapshotStore(OfflineCloudIpStore):
    def get(self, provider: str) -> set[str] | None:
        return None


class EmptySnapshotStore(OfflineCloudIpStore):
    def get(self, provider: str) -> set[str] | None:
        return set()


def _config(ranges: list[str] | None = None) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_redis=False,
        enable_agent=False,
        enable_dynamic_rules=False,
        lazy_init=False,
        ban_on_hostile_signals=False,
        enable_penetration_detection=False,
        rate_limit=10000,
        block_cloud_providers={"AWS"},
        cloud_ip_store=OfflineCloudIpStore(ranges) if ranges else OfflineCloudIpStore(),
    )


def _running_app(config: SyncSecurityConfig) -> SecurityCheckPipeline:
    middleware = build_middleware(config, SecurityDecorator(config))
    pipeline = build_default_pipeline(middleware)
    HandlerInitializer(config=config).initialize_redis_handlers()
    return pipeline


def _status(pipeline: SecurityCheckPipeline) -> int | None:
    response: GuardResponse | None = pipeline.execute(
        SyncMockGuardRequest(path="/x", client_host=CLIENT)
    )
    return None if response is None else response.status_code


def _four_together(pipeline: SecurityCheckPipeline) -> list[int | None]:
    with ThreadPoolExecutor(max_workers=4) as pool:
        return list(pool.map(lambda _: _status(pipeline), range(4)))


def _manager(config: SyncSecurityConfig) -> CloudManager:
    return cloud_handler_for(config)


def test_requests_concurrent_with_the_first_after_a_switch_are_all_blocked() -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    store = SlowStore(BLOCKING, delay=0.2)

    config.cloud_ip_store = store

    assert _four_together(pipeline) == [403, 403, 403, 403]
    assert store.gets == 1
    assert _manager(config).store_switched is False


def test_a_read_that_raises_leaves_the_flag_set_and_the_next_request_blocks() -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    store = RaisesOnceStore()

    config.cloud_ip_store = store

    assert _status(pipeline) is None
    assert _manager(config).store_switched is True
    assert _status(pipeline) is None
    assert store.gets == 1
    _manager(config)._switch_retry_at = time.monotonic() - 1
    assert _status(pipeline) == 403
    assert store.gets == 2
    assert _manager(config).store_switched is False


def test_a_store_that_never_answers_holds_no_request_past_the_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    manager = _manager(config)
    monkeypatch.setattr(manager, "_SWITCH_READ_BOUND_SECONDS", 0.2)
    store = NeverAnswersStore()
    config.cloud_ip_store = store

    started = time.monotonic()
    statuses = _four_together(pipeline)
    elapsed = time.monotonic() - started

    assert statuses == [None, None, None, None]
    assert elapsed < 1.5
    assert store.gets == 1
    assert manager.store_switched is True
    store.release.set()
    deadline = time.monotonic() + 5
    while _status(pipeline) is None and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _status(pipeline) == 403


def test_a_store_without_a_snapshot_keeps_the_old_ranges_serving() -> None:
    # Decided behavior: a missing or empty snapshot never unblocks a client the
    # app already blocks; the regular refresh replaces the ranges, which is the
    # safer failure than serving no ranges.
    for snapshotless in (NoSnapshotStore(BLOCKING), EmptySnapshotStore(BLOCKING)):
        cloud_module._APP_CLOUD_MANAGERS.forget_default()
        config = _config(BLOCKING)
        pipeline = _running_app(config)
        assert _status(pipeline) == 403

        config.cloud_ip_store = snapshotless

        assert _status(pipeline) == 403
        assert _status(pipeline) == 403


class FailsForTheFirstProviderStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.read: list[str] = []

    def get(self, provider: str) -> set[str] | None:
        self.read.append(provider)
        if len(self.read) == 1:
            raise ConnectionError("first key unreachable")
        return super().get(provider)


def test_a_switch_to_a_healthy_store_is_adopted_while_a_hung_read_hangs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    monkeypatch.setattr(_manager(config), "_SWITCH_READ_BOUND_SECONDS", 0.3)
    hung = NeverAnswersStore()
    config.cloud_ip_store = hung
    assert _status(pipeline) is None

    config.cloud_ip_store = OfflineCloudIpStore(BLOCKING)

    started = time.monotonic()
    assert _status(pipeline) == 403
    assert time.monotonic() - started < 0.25
    hung.release.set()


def test_requests_after_the_bound_of_a_hung_read_do_not_wait_or_start_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    monkeypatch.setattr(_manager(config), "_SWITCH_READ_BOUND_SECONDS", 0.2)
    store = NeverAnswersStore()
    config.cloud_ip_store = store
    assert _status(pipeline) is None
    time.sleep(0.1)

    slowest = 0.0
    for _ in range(20):
        started = time.monotonic()
        assert _status(pipeline) is None
        slowest = max(slowest, time.monotonic() - started)

    assert slowest < 0.1
    assert store.gets == 1
    store.release.set()


def test_a_provider_that_fails_first_never_starves_the_one_after_it() -> None:
    manager = CloudManager._fresh()
    store = FailsForTheFirstProviderStore()
    manager._store = store

    with pytest.raises(ConnectionError):
        manager._refresh_from_store_or_providers(["AWS", "GCP"], 0, read_only=True)

    assert sorted(store.read) == ["AWS", "GCP"]
    assert manager.ip_ranges[store.read[1]]


class RaisesUntilToldStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0
        self.healthy = False

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        if not self.healthy:
            raise ConnectionError("store unreachable")
        return super().get(provider)


def test_a_switched_store_that_keeps_failing_is_read_once_per_retry_window(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    manager = _manager(config)
    store = RaisesUntilToldStore()
    config.cloud_ip_store = store

    with caplog.at_level(logging.INFO, logger=manager.logger.name):
        for _ in range(100):
            assert _status(pipeline) is None
        assert store.gets == 1
        errors = [r for r in caplog.records if r.levelno == logging.ERROR]
        assert len(errors) == 1

        manager._switch_retry_at = time.monotonic() - 1
        assert _status(pipeline) is None
        assert store.gets == 2
        assert len([r for r in caplog.records if r.levelno == logging.ERROR]) == 1

        store.healthy = True
        manager._switch_retry_at = time.monotonic() - 1
        assert _status(pipeline) == 403
        assert manager.store_switched is False
        recovered = [r for r in caplog.records if r.levelno == logging.INFO]
        assert [r for r in recovered if "read again" in r.getMessage()] != []
        assert len([r for r in recovered if "read again" in r.getMessage()]) == 1


class HangThenRaiseStore(OfflineCloudIpStore):
    def __init__(self, error: Exception | None = None) -> None:
        super().__init__(BLOCKING)
        self.release = threading.Event()
        self.error = error or ConnectionError("old store down")

    def get(self, provider: str) -> set[str] | None:
        self.release.wait(10)
        raise self.error


class AlwaysRaisesStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        raise ConnectionError("new store down")


def _read_in_flight(manager: CloudManager) -> threading.Event:
    read = manager._switch_read
    assert read is not None
    return read[0]


def _switch_while_the_old_read_hangs(
    monkeypatch: pytest.MonkeyPatch,
    new: OfflineCloudIpStore,
    old_error: Exception | None = None,
) -> tuple[SecurityCheckPipeline, CloudManager, HangThenRaiseStore, threading.Event]:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    manager = _manager(config)
    monkeypatch.setattr(manager, "_SWITCH_READ_BOUND_SECONDS", 0.05)
    old = HangThenRaiseStore(old_error)
    config.cloud_ip_store = old
    _status(pipeline)
    old_read_done = _read_in_flight(manager)
    config.cloud_ip_store = new
    assert _manager(config) is manager
    return pipeline, manager, old, old_read_done


@pytest.mark.parametrize(
    ("old_read_fails", "old_error"),
    [
        (False, None),
        (True, None),
        (True, DownloaderNotInstalledError("old store has no downloader")),
    ],
)
def test_a_replaced_store_failing_late_leaves_the_new_store_backoff(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    old_read_fails: bool,
    old_error: Exception | None,
) -> None:
    new = AlwaysRaisesStore()
    pipeline, manager, old, old_read_done = _switch_while_the_old_read_hangs(
        monkeypatch, new, old_error
    )
    with caplog.at_level(logging.INFO, logger=manager.logger.name):
        _status(pipeline)
        assert _read_in_flight(manager).wait(10)
        reads_of_the_new_store = new.gets
        if old_read_fails:
            old.release.set()
            assert old_read_done.wait(10)
        for _ in range(10):
            _status(pipeline)
    old.release.set()
    errors = [
        r.getMessage()
        for r in caplog.records
        if r.levelno == logging.ERROR and "switched cloud IP store" in r.getMessage()
    ]
    assert manager._switch_retry_store is new
    assert new.gets == reads_of_the_new_store
    assert errors == ["Failed to read the switched cloud IP store: new store down"]


def test_a_replaced_store_failing_late_leaves_the_ranges_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipeline, manager, old, old_read_done = _switch_while_the_old_read_hangs(
        monkeypatch, NoSnapshotStore()
    )
    _status(pipeline)
    del manager.ip_ranges["AWS"]
    served = {provider: set(nets) for provider, nets in manager.ip_ranges.items()}
    old.release.set()
    assert old_read_done.wait(10)
    assert manager.ip_ranges == served


class ReportingLock:
    """A lock that says when a thread had to wait for it, and can hold one named
    thread back before it takes the lock."""

    def __init__(
        self,
        settled: threading.Event,
        held_back: str | None = None,
        go: threading.Event | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._settled = settled
        self._held_back = held_back
        self._go = go
        self.waited = False
        self.holder_is_asking = threading.Event()

    def __enter__(self) -> None:
        if self._go is not None and threading.current_thread().name == self._held_back:
            self.holder_is_asking.set()
            self._go.wait()
        if not self._lock.acquire(blocking=False):
            self.waited = True
            self._settled.set()
            self._lock.acquire()

    def __exit__(self, *_: object) -> None:
        self._lock.release()


class NoDownloaderStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0
        self.release = threading.Event()

    def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        self.release.wait(10)
        raise DownloaderNotInstalledError("no httpx")


def test_a_store_without_a_downloader_reaches_every_waiting_request(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = CloudManager._fresh()
    store = NoDownloaderStore()
    manager.switch_store_of_the_serving_app(store)
    raised: list[BaseException | None] = []

    def request() -> None:
        try:
            manager.adopt_the_switched_store(["AWS"])
            raised.append(None)
        except DownloaderNotInstalledError as error:
            raised.append(error)

    with caplog.at_level(logging.INFO, logger=manager.logger.name):
        threads = [threading.Thread(target=request) for _ in range(3)]
        for thread in threads:
            thread.start()
        store.release.set()
        for thread in threads:
            thread.join(30)

    assert [type(result) for result in raised] == [DownloaderNotInstalledError] * 3
    assert manager._switch_failures == 0
    assert manager.store_switched is True
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


def test_a_missing_downloader_nobody_waited_for_is_raised_to_the_next_request(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CloudManager._fresh()
    monkeypatch.setattr(manager, "_SWITCH_READ_BOUND_SECONDS", 0.05)
    store = NoDownloaderStore()
    manager.switch_store_of_the_serving_app(store)
    manager.adopt_the_switched_store(["AWS"])
    read = manager._switch_read
    assert read is not None
    assert not read[0].is_set()

    store.release.set()
    assert read[0].wait(10)

    with pytest.raises(DownloaderNotInstalledError):
        manager.adopt_the_switched_store(["AWS"])
    assert store.gets == 2


def test_a_failure_of_the_same_store_inside_its_retry_window_counts_once(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = CloudManager._fresh()
    store = OfflineCloudIpStore(BLOCKING)
    with caplog.at_level(logging.ERROR, logger=manager.logger.name):
        manager._note_switched_read_failure(store, ConnectionError("first"))
        manager._note_switched_read_failure(store, ConnectionError("second"))

    assert manager._switch_failures == 1
    assert len(caplog.records) == 1


def test_a_thread_that_waited_for_the_lock_starts_no_read_inside_the_retry_window(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CloudManager._fresh()
    store = AlwaysRaisesStore()
    manager.switch_store_of_the_serving_app(store)
    go = threading.Event()
    lock = ReportingLock(threading.Event(), held_back="late", go=go)
    monkeypatch.setattr(manager, "_switch_lock", lock)
    late = threading.Thread(
        target=lambda: manager.adopt_the_switched_store(["AWS"]), name="late"
    )
    late.start()
    assert lock.holder_is_asking.wait(10)

    manager.adopt_the_switched_store(["AWS"])
    assert manager._switch_failures == 1
    go.set()
    late.join(10)

    assert store.gets == 1
    assert manager._switch_failures == 1


def test_an_old_read_never_overwrites_the_ranges_of_a_store_switched_meanwhile(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CloudManager._fresh()
    old, new = OfflineCloudIpStore(["10.0.0.0/8"]), OfflineCloudIpStore(["30.0.0.0/8"])
    manager.switch_store_of_the_serving_app(old)
    settled, in_adopt = threading.Event(), threading.Event()
    monkeypatch.setattr(manager, "_switch_lock", ReportingLock(settled))
    real_adopt = manager._adopt_cached_ranges
    adopted: list[str] = []

    def pausing_adopt(provider: str, cached: set[str] | None) -> bool:
        adopted.append(provider)
        if len(adopted) == 1:
            in_adopt.set()
            assert settled.wait(10)
        return real_adopt(provider, cached)

    monkeypatch.setattr(manager, "_adopt_cached_ranges", pausing_adopt)

    def switch_and_read_the_new_store() -> None:
        assert in_adopt.wait(10)
        manager.switch_store_of_the_serving_app(new)
        manager.adopt_the_switched_store(["AWS"])
        settled.set()

    switcher = threading.Thread(target=switch_and_read_the_new_store)
    switcher.start()
    manager._read_the_snapshot(old, ["AWS"])
    switcher.join(10)

    assert manager.store_switched is False
    assert {str(net) for net in manager.ip_ranges["AWS"]} == {"30.0.0.0/8"}


def test_two_managers_never_wait_for_each_others_lock() -> None:
    first, second = CloudManager._fresh(), CloudManager._fresh()

    assert first._switch_lock is not second._switch_lock
    with first._switch_lock:
        second.switch_store_of_the_serving_app(OfflineCloudIpStore(BLOCKING))
        second.adopt_the_switched_store(["AWS"])

    assert second.store_switched is False


def test_a_store_assignment_and_requests_are_never_held_by_a_hung_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config()
    pipeline = _running_app(config)
    assert _status(pipeline) is None
    monkeypatch.setattr(_manager(config), "_SWITCH_READ_BOUND_SECONDS", 0.05)
    hung = NeverAnswersStore()
    config.cloud_ip_store = hung
    assert _status(pipeline) is None
    assigned = threading.Event()

    def assign() -> None:
        config.cloud_ip_store = OfflineCloudIpStore(BLOCKING)
        assigned.set()

    thread = threading.Thread(target=assign)
    thread.start()
    returned = assigned.wait(10)
    statuses: list[int | None] = []
    requester = threading.Thread(
        target=lambda: statuses.append(_status(pipeline)), daemon=True
    )
    requester.start()
    requester.join(10)
    answered = not requester.is_alive()
    hung.release.set()
    thread.join(10)

    assert returned
    assert answered
    assert statuses == [403]
