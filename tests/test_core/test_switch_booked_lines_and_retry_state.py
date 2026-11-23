import gc
import logging
import uuid
import weakref
from collections.abc import Callable, Iterator

import pytest

from guard_core.handlers.cloud_handler import CloudManager
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol
from guard_core.testing import OfflineCloudIpStore

BLOCKING = ["198.51.100.7/32"]


class FailsStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)
        self.gets = 0

    async def get(self, provider: str) -> set[str] | None:
        self.gets += 1
        raise ConnectionError("store unreachable")


class Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.levels: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.levels.append(record.levelname)


_LOGGERS: list[logging.Logger] = []


def _manager() -> tuple[CloudManager, Lines]:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.booked.lines.{uuid.uuid4().hex}")
    _LOGGERS.append(manager.logger)
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    lines = Lines()
    manager.logger.addHandler(lines)
    return manager, lines


@pytest.fixture(autouse=True)
def _release_the_loggers_of_the_test() -> Iterator[None]:
    yield
    while _LOGGERS:
        logger = _LOGGERS.pop()
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
        for log_filter in list(logger.filters):
            logger.removeFilter(log_filter)


class FalsyError(RuntimeError):
    def __bool__(self) -> bool:
        return False


async def test_a_replaced_store_that_failed_is_not_kept_alive_by_the_retry_state() -> (
    None
):
    manager, _ = _manager()
    failed = FailsStore()
    manager.switch_store_of_the_serving_app(failed)
    await manager.adopt_the_switched_store(["AWS"])
    assert failed.gets
    alive = weakref.ref(failed)

    manager.switch_store_of_the_serving_app(OfflineCloudIpStore(BLOCKING))
    del failed
    gc.collect()

    assert alive() is None
    assert manager._switch_failures == 0


async def test_putting_the_same_store_again_keeps_its_retry_window() -> None:
    manager, _ = _manager()
    failed = FailsStore()
    manager.switch_store_of_the_serving_app(failed)
    await manager.adopt_the_switched_store(["AWS"])
    gets = failed.gets

    manager.set_store(failed)
    await manager.adopt_the_switched_store(["AWS"])

    assert failed.gets == gets
    assert manager._switch_retry_store is failed


class Plain(OfflineCloudIpStore):
    pass


class EqualToAnyPlain(Plain):
    def __eq__(self, other: object) -> bool:
        return isinstance(other, Plain)

    __hash__ = Plain.__hash__


def _put(manager: CloudManager, store: CloudIpStoreProtocol) -> None:
    manager._put_the_store_in_force(store, False, switched=True)


def test_a_store_switched_away_and_back_keeps_its_outage_and_backoff() -> None:
    manager, lines = _manager()
    a, b = Plain(), Plain()
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    _put(manager, b)
    _put(manager, a)

    assert manager._switch_failures == 1
    assert manager._switched_store_read_is_backing_off()
    manager._book_the_switched_read(a, ValueError("down again"))
    manager._book_the_switched_read(a, None)
    assert lines.levels == ["ERROR", "INFO"]


def test_a_store_switched_back_recovers_with_the_line_of_its_own_outage() -> None:
    manager, lines = _manager()
    a, b = Plain(), Plain()
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    _put(manager, b)
    _put(manager, a)
    manager._book_the_switched_read(a, None)

    assert lines.levels == ["ERROR", "INFO"]


def test_a_store_that_only_equals_the_failed_one_never_inherits_its_outage() -> None:
    manager, lines = _manager()
    a, other = EqualToAnyPlain(), EqualToAnyPlain()
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    _put(manager, other)
    _put(manager, a)
    _put(manager, other)
    manager._book_the_switched_read(other, None)

    assert lines.levels == ["ERROR"]


def test_a_replaced_store_that_failed_is_released_while_its_state_waits() -> None:
    manager, _ = _manager()
    a = Plain()
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    alive = weakref.ref(a)
    _put(manager, Plain())
    del a
    gc.collect()

    assert alive() is None


class SlottedStore:
    """A store that cannot be weakly referenced."""

    __slots__ = ()

    async def get(self, provider: str) -> set[str] | None:
        return None

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        pass

    async def clear(self) -> None:
        pass


def test_a_slotted_store_keeps_its_outage_across_a_switch_back() -> None:
    manager, lines = _manager()
    a, b = SlottedStore(), Plain()
    with pytest.raises(TypeError):
        weakref.ref(a)
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    _put(manager, b)
    _put(manager, a)

    assert manager._switch_failures == 1
    assert manager._switched_store_read_is_backing_off()
    manager._book_the_switched_read(a, None)
    assert lines.levels == ["ERROR", "INFO"]


def _a_failed_slotted_store_in_force(manager: CloudManager) -> SlottedStore:
    store = SlottedStore()
    _put(manager, store)
    manager._book_the_switched_read(store, ValueError("down"))
    return store


def test_the_store_replaced_last_keeps_its_outage_among_slotted_stores() -> None:
    manager, _ = _manager()
    _a_failed_slotted_store_in_force(manager)
    second = _a_failed_slotted_store_in_force(manager)
    _put(manager, Plain())

    _put(manager, second)

    assert manager._switch_failures == 1


def test_an_earlier_slotted_store_is_not_kept_once_another_is_replaced() -> None:
    manager, _ = _manager()
    first = _a_failed_slotted_store_in_force(manager)
    _a_failed_slotted_store_in_force(manager)
    _put(manager, Plain())

    _put(manager, first)

    assert manager._switch_failures == 0


def test_the_store_replaced_last_is_released_by_the_next_replacement() -> None:
    manager, _ = _manager()
    kept = _a_failed_slotted_store_in_force(manager)
    _put(manager, Plain())
    _put(manager, Plain())

    _put(manager, kept)

    assert manager._switch_failures == 0


@pytest.mark.parametrize("make", [SlottedStore, Plain], ids=["slotted", "weakable"])
def test_a_store_put_again_while_in_force_never_releases_the_outage_kept_for_another(
    make: Callable[[], CloudIpStoreProtocol],
) -> None:
    manager, lines = _manager()
    a, b = make(), Plain()
    _put(manager, a)
    manager._book_the_switched_read(a, ValueError("down"))
    _put(manager, b)
    _put(manager, b)
    _put(manager, a)
    manager._book_the_switched_read(a, None)

    assert lines.levels == ["ERROR", "INFO"]


async def test_the_first_failure_of_a_snapshot_read_is_kept_when_falsy() -> None:
    manager, _ = _manager()
    errors: list[Exception] = [FalsyError("first"), RuntimeError("second")]

    class FailsTwice(Plain):
        async def get(self, provider: str) -> set[str] | None:
            raise errors.pop(0)

    store = FailsTwice()
    _put(manager, store)

    with pytest.raises(FalsyError, match="first"):
        await manager._read_the_snapshot(store, ["AWS", "GCP"])
