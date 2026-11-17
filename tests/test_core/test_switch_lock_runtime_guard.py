import _warnings
import ast
import inspect
import logging
import warnings
from collections.abc import Awaitable, Callable
from functools import partial
from pathlib import Path
from warnings import warn as warn_bound_before_the_guard

import pytest

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers._cloud_switched_read import SwitchedReads
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.testing import OfflineCloudIpStore
from tests.switch_lock_guard import (
    join_all,
    record_started_threads,
    watching_the_switch_lock,
)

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


async def _drain_a_line_that_is_interrupted(manager: CloudManager) -> list[str]:
    def interrupted() -> None:
        raise KeyboardInterrupt

    with manager._switch_lock:
        manager._book_the_line(interrupted)
        manager._book_the_line(partial(manager._note_switched_read_recovered, 1))
    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()
    return ["INFO"]


async def _drain_more_lines_than_the_cap(manager: CloudManager) -> list[str]:
    with manager._switch_lock:
        for _ in range(9):
            manager._book_the_line(partial(manager._note_switched_read_recovered, 1))
    manager._emit_the_booked_lines()
    return ["INFO"] * 9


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
    "drain_a_line_that_is_interrupted": _drain_a_line_that_is_interrupted,
    "drain_more_lines_than_the_cap": _drain_more_lines_than_the_cap,
}


@pytest.mark.parametrize("path", sorted(DRIVEN_PATHS))
async def test_no_log_record_or_warning_is_made_while_the_switch_lock_is_held(
    monkeypatch: pytest.MonkeyPatch, path: str
) -> None:
    manager, lines = _manager()
    started = record_started_threads(monkeypatch)
    with watching_the_switch_lock(manager, monkeypatch) as watch:
        written = await DRIVEN_PATHS[path](manager)
        join_all(started)

    assert watch.made_under_the_lock == []
    assert lines.levels == written


def _functions_that_take_the_switch_lock() -> set[str]:
    source = Path(inspect.getsourcefile(SwitchedReads) or "").read_text()
    names = set()
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for node in ast.walk(function):
            if isinstance(node, ast.Attribute) and node.attr == "_switch_lock":
                names.add(function.name)
    return names - {"__init__"}


async def test_every_function_that_takes_the_switch_lock_is_driven_by_a_case(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    taken_by: set[str] = set()
    for case in DRIVEN_PATHS.values():
        manager, _ = _manager()
        started = record_started_threads(monkeypatch)
        with watching_the_switch_lock(manager, monkeypatch) as watch:
            await case(manager)
            join_all(started)
        taken_by |= watch.taken_by

    sites = _functions_that_take_the_switch_lock()
    assert len(sites) >= 9
    assert sites - taken_by == set()


def _the_guard_reports(
    monkeypatch: pytest.MonkeyPatch, act: Callable[[], object]
) -> list[str]:
    manager, _ = _manager()
    with watching_the_switch_lock(manager, monkeypatch) as watch:
        with manager._switch_lock:
            act()
    return watch.made_under_the_lock


def _a_record() -> logging.LogRecord:
    return logging.LogRecord("elsewhere", logging.INFO, "f", 1, "m", (), None)


@pytest.mark.parametrize(
    "act",
    [
        lambda: logging.getLogger("elsewhere").warning("a module logger"),
        lambda: logging.warning("the root logger"),
        lambda: logging.getLogger("elsewhere").handle(_a_record()),
        lambda: Lines().handle(_a_record()),
        lambda: warnings.warn("a warning", stacklevel=1),
        lambda: warnings.warn_explicit("a warning", UserWarning, "f", 1),
        lambda: warn_bound_before_the_guard("a prebound warn", stacklevel=1),
        lambda: _warnings.warn("the C entry point", stacklevel=1),
    ],
    ids=[
        "logger",
        "root",
        "logger-handle",
        "handler-handle",
        "warn",
        "warn-explicit",
        "prebound-warn",
        "c-warn",
    ],
)
def test_the_guard_reports_every_log_write_and_warning_under_the_lock_by_call_site(
    monkeypatch: pytest.MonkeyPatch, act: Callable[[], object]
) -> None:
    made = _the_guard_reports(monkeypatch, act)

    assert made
    assert all("test_switch_lock_runtime_guard.py:" in site for site in made)


def test_the_guard_ignores_what_is_made_outside_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _ = _manager()
    with watching_the_switch_lock(manager, monkeypatch) as watch:
        logging.getLogger("elsewhere").handle(_a_record())

    assert watch.made_under_the_lock == []
