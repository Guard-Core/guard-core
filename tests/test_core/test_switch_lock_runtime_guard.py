import logging
import warnings
from collections.abc import Awaitable, Callable
from functools import partial

import pytest

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.testing import OfflineCloudIpStore
from tests.switch_lock_guard import watching_the_switch_lock

BLOCKING = ["198.51.100.7/32"]


class Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.levels: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.levels.append(record.levelname)


class ToldStore(OfflineCloudIpStore):
    """A store that answers as it is told: with a snapshot, an error or neither."""

    def __init__(self, answer: object = None) -> None:
        super().__init__(BLOCKING)
        self.answer = answer

    async def get(self, provider: str) -> set[str] | None:
        if isinstance(self.answer, Exception):
            raise self.answer
        if isinstance(self.answer, set):
            return self.answer
        return await super().get(provider)


def _manager() -> tuple[CloudManager, Lines]:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.lock.guard.{id(manager)}")
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    lines = Lines()
    manager.logger.addHandler(lines)
    return manager, lines


async def _adopt(manager: CloudManager) -> None:
    await manager.adopt_the_switched_store(["AWS"])


async def _adopt_a_usable_snapshot(manager: CloudManager) -> list[str]:
    manager.switch_store_of_the_serving_app(ToldStore())
    await _adopt(manager)
    return []


async def _adopt_an_unusable_snapshot(manager: CloudManager) -> list[str]:
    manager.switch_store_of_the_serving_app(ToldStore({"not-a-network"}))
    await _adopt(manager)
    return ["WARNING"]


async def _adopt_an_empty_snapshot(manager: CloudManager) -> list[str]:
    manager.switch_store_of_the_serving_app(ToldStore(set()))
    await _adopt(manager)
    return ["WARNING"]


async def _fail_to_read(manager: CloudManager) -> list[str]:
    manager.switch_store_of_the_serving_app(ToldStore(ConnectionError("down")))
    await _adopt(manager)
    return ["ERROR"]


async def _fail_then_be_asked_inside_the_retry_window(
    manager: CloudManager,
) -> list[str]:
    await _fail_to_read(manager)
    await _adopt(manager)
    return ["ERROR"]


async def _fail_then_recover(manager: CloudManager) -> list[str]:
    store = ToldStore(ConnectionError("down"))
    manager.switch_store_of_the_serving_app(store)
    await _adopt(manager)
    store.answer = None
    manager._switch_retry_at = 0.0
    await _adopt(manager)
    return ["ERROR", "INFO"]


async def _read_a_store_without_a_downloader(manager: CloudManager) -> list[str]:
    manager.switch_store_of_the_serving_app(
        ToldStore(DownloaderNotInstalledError("none"))
    )
    with pytest.raises(DownloaderNotInstalledError):
        await _adopt(manager)
    return []


async def _book_the_read_of_a_replaced_store(manager: CloudManager) -> list[str]:
    old = ToldStore()
    manager.switch_store_of_the_serving_app(old)
    manager.switch_store_of_the_serving_app(ToldStore())
    manager._book_the_switched_read(old, ConnectionError("late"))
    return []


async def _put_the_store_in_force(manager: CloudManager) -> list[str]:
    manager.set_store(ToldStore())
    manager.switch_store_of_the_serving_app(ToldStore())
    manager._store_before_first_app = (ToldStore(), False)
    manager.forget_state_of_the_gone_app()
    return []


async def _drain_a_line_that_raises(manager: CloudManager) -> list[str]:
    def boom() -> None:
        raise RuntimeError("a log write failed")

    with manager._switch_lock:
        manager._book_the_line(boom)
        manager._book_the_line(partial(manager._note_switched_read_recovered, 1))
    with pytest.raises(RuntimeError):
        manager._emit_the_booked_lines()
    return ["INFO"]


DRIVEN_PATHS: dict[str, Callable[[CloudManager], Awaitable[list[str]]]] = {
    "adopt_a_usable_snapshot": _adopt_a_usable_snapshot,
    "adopt_an_unusable_snapshot": _adopt_an_unusable_snapshot,
    "adopt_an_empty_snapshot": _adopt_an_empty_snapshot,
    "fail_to_read": _fail_to_read,
    "fail_then_be_asked_inside_the_retry_window": (
        _fail_then_be_asked_inside_the_retry_window
    ),
    "fail_then_recover": _fail_then_recover,
    "read_a_store_without_a_downloader": _read_a_store_without_a_downloader,
    "book_the_read_of_a_replaced_store": _book_the_read_of_a_replaced_store,
    "put_the_store_in_force": _put_the_store_in_force,
    "drain_a_line_that_raises": _drain_a_line_that_raises,
}


@pytest.mark.parametrize("path", sorted(DRIVEN_PATHS))
async def test_no_log_record_or_warning_is_made_while_the_switch_lock_is_held(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    manager, lines = _manager()
    with watching_the_switch_lock(manager, monkeypatch) as made_under_the_lock:
        written = await DRIVEN_PATHS[path](manager)

    assert made_under_the_lock == []
    assert lines.levels == written


def test_the_guard_reports_a_log_call_and_a_warning_made_under_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _ = _manager()
    with watching_the_switch_lock(manager, monkeypatch) as made_under_the_lock:
        logging.getLogger("elsewhere").warning("outside the manager")
        assert made_under_the_lock == []
        with manager._switch_lock:
            logging.getLogger("elsewhere").warning("a module logger")
            logging.warning("the root logger")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                warnings.warn("a warning", stacklevel=1)

    assert [site.split(" at ")[0] for site in made_under_the_lock] == [
        "log call on 'elsewhere'",
        "log record",
        "log call on 'root'",
        "log record",
        "warning",
    ]
