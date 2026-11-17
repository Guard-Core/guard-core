import gc
import logging
import os
import subprocess
import sys
import threading
import weakref
from collections.abc import Callable
from functools import partial
from pathlib import Path

import pytest

from guard_core.handlers.cloud_handler import CloudManager
from guard_core.testing import OfflineCloudIpStore

BLOCKING = ["198.51.100.7/32"]
LINES_PER_DRAIN = 8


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


class RaisesForTheFirstLines(logging.Filter):
    def __init__(self, count: int) -> None:
        super().__init__()
        self.count = count
        self.raised = 0

    def filter(self, record: logging.LogRecord) -> bool:
        if self.raised < self.count:
            self.raised += 1
            raise RuntimeError(f"log filter failure {self.raised}")
        return True


def _manager() -> tuple[CloudManager, Lines]:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.booked.lines.{id(manager)}")
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    lines = Lines()
    manager.logger.addHandler(lines)
    return manager, lines


def _book_an_outage_and_its_recovery(manager: CloudManager) -> None:
    with manager._switch_lock:
        manager._book_the_line(
            lambda: manager._note_switched_read_failure(ValueError("down"))
        )
        manager._book_the_line(lambda: manager._note_switched_read_recovered(1))


@pytest.fixture
def started_threads(monkeypatch: pytest.MonkeyPatch) -> list[threading.Thread]:
    started: list[threading.Thread] = []
    real_start = threading.Thread.start

    def start(self: threading.Thread) -> None:
        real_start(self)
        started.append(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    return started


def _finish_the_handed_on_drains(started: list[threading.Thread]) -> None:
    joined = 0
    while joined < len(started):
        started[joined].join(10)
        assert not started[joined].is_alive()
        joined += 1


def test_a_log_write_that_raises_never_strands_the_lines_behind_it() -> None:
    manager, lines = _manager()
    manager.logger.addFilter(RaisesForTheFirstLines(1))
    _book_an_outage_and_its_recovery(manager)

    with pytest.raises(RuntimeError, match="log filter failure 1"):
        manager._emit_the_booked_lines()

    assert lines.levels == ["INFO"]
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


def test_the_first_of_several_failing_writes_is_raised_once_the_queue_is_empty() -> (
    None
):
    manager, lines = _manager()
    manager.logger.addFilter(RaisesForTheFirstLines(2))
    _book_an_outage_and_its_recovery(manager)
    with manager._switch_lock:
        manager._book_the_line(lambda: manager._note_switched_read_recovered(2))

    with pytest.raises(RuntimeError, match="log filter failure 1"):
        manager._emit_the_booked_lines()

    assert lines.levels == ["INFO"]
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


def _book_numbered_lines(
    manager: CloudManager, count: int, written: list[tuple[int, threading.Thread]]
) -> None:
    def line(number: int) -> Callable[[], None]:
        return lambda: written.append((number, threading.current_thread()))

    with manager._switch_lock:
        for number in range(count):
            manager._book_the_line(line(number))


def test_one_caller_writes_at_most_the_cap_and_the_rest_is_written_in_order(
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    written: list[tuple[int, threading.Thread]] = []
    total = LINES_PER_DRAIN * 2 + 3
    _book_numbered_lines(manager, total, written)

    manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started_threads)

    here = threading.current_thread()
    assert [number for number, _ in written] == list(range(total))
    assert sum(1 for _, thread in written if thread == here) <= LINES_PER_DRAIN
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


def test_lines_booked_by_other_threads_meanwhile_never_make_one_caller_write_them_all(
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    written: list[tuple[int, threading.Thread]] = []
    entered, release = threading.Event(), threading.Event()

    def held_line() -> None:
        entered.set()
        assert release.wait(10)
        written.append((0, threading.current_thread()))

    with manager._switch_lock:
        manager._book_the_line(held_line)
    draining = threading.Thread(target=manager._emit_the_booked_lines, daemon=True)
    draining.start()
    assert entered.wait(10)
    booked_meanwhile = LINES_PER_DRAIN * 4
    later: list[tuple[int, threading.Thread]] = []
    _book_numbered_lines(manager, booked_meanwhile, later)
    manager._emit_the_booked_lines()
    release.set()
    draining.join(10)
    _finish_the_handed_on_drains(started_threads)

    writers: dict[threading.Thread, int] = {}
    for _, thread in written + later:
        writers[thread] = writers.get(thread, 0) + 1
    assert [number for number, _ in later] == list(range(booked_meanwhile))
    assert max(writers.values()) <= LINES_PER_DRAIN
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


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


EXIT_SCRIPT = """
import importlib, logging, sys, time
manager = importlib.import_module(sys.argv[1]).CloudManager._fresh()
manager.logger = logging.getLogger("exit")
manager.logger.propagate = False
manager.logger.setLevel(logging.DEBUG)

class Slow(logging.Handler):
    def emit(self, record):
        time.sleep(0.02)
        print(record.getMessage(), flush=True)

manager.logger.addHandler(Slow())
with manager._switch_lock:
    for i in range(30):
        manager._book_the_line(lambda i=i: manager.logger.info(f"L{i}"))
manager._emit_the_booked_lines()
"""


def test_every_booked_line_is_written_before_the_interpreter_exits() -> None:
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run(
        [sys.executable, "-c", EXIT_SCRIPT, CloudManager.__module__],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    assert done.stdout.split() == [f"L{i}" for i in range(30)]


def test_the_lines_an_interrupt_left_queued_are_written(
    started_threads: list[threading.Thread],
) -> None:
    manager, lines = _manager()
    written: list[str] = []

    def interrupted() -> None:
        raise KeyboardInterrupt

    with manager._switch_lock:
        manager._book_the_line(lambda: written.append("first"))
        manager._book_the_line(interrupted)
        manager._book_the_line(lambda: written.append("second"))
        manager._book_the_line(lambda: written.append("third"))

    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started_threads)

    assert written == ["first", "second", "third"]
    assert manager._switch_lines == ()
    assert not manager._switch_emitting
    assert lines.levels == []


def test_a_failed_write_in_a_drain_no_caller_waits_for_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
) -> None:
    manager, lines = _manager()
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)

    class FailsOnTheTwelfth(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            if record.getMessage() == "L12":
                raise RuntimeError("filter failed on L12")
            return True

    manager.logger.addFilter(FailsOnTheTwelfth())
    with manager._switch_lock:
        for i in range(30):
            manager._book_the_line(partial(manager.logger.info, f"L{i}"))

    manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started_threads)

    assert hook_calls == []
    assert "filter failed on L12" in capsys.readouterr().err
    assert len(lines.levels) == 29
    assert manager._switch_lines == ()


class Plain(OfflineCloudIpStore):
    pass


class EqualToAnyPlain(Plain):
    def __eq__(self, other: object) -> bool:
        return isinstance(other, Plain)

    __hash__ = Plain.__hash__


def _put(manager: CloudManager, store: Plain) -> None:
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
