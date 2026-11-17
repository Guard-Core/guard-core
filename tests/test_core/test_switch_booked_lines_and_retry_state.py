import gc
import io
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
import weakref
from collections.abc import Callable, Iterator
from functools import partial
from pathlib import Path

import pytest

from guard_core.handlers import _cloud_switched_read
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol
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


class FalsyError(RuntimeError):
    def __bool__(self) -> bool:
        return False


def test_the_first_failure_is_kept_when_its_exception_is_falsy() -> None:
    manager, _ = _manager()
    errors: list[Exception] = [FalsyError("first"), RuntimeError("second")]

    def fail() -> None:
        raise errors.pop(0)

    with manager._switch_lock:
        manager._book_the_line(fail)
        manager._book_the_line(fail)

    with pytest.raises(FalsyError, match="first"):
        manager._emit_the_booked_lines()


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


HANG_SCRIPT = """
import importlib, logging, sys, threading, time
manager = importlib.import_module(sys.argv[1]).CloudManager._fresh()
manager.logger = logging.getLogger("hang")
manager.logger.propagate = False
manager.logger.setLevel(logging.DEBUG)

class Hangs(logging.Handler):
    def emit(self, record):
        if record.getMessage() == "L10":
            time.sleep(3600)

manager.logger.addHandler(Hangs())
with manager._switch_lock:
    for i in range(30):
        manager._book_the_line(lambda i=i: manager.logger.info(f"L{i}"))
manager._emit_the_booked_lines()
"""


def test_a_hung_handler_never_holds_the_exit_and_the_unwritten_count_is_reported() -> (
    None
):
    root = Path(__file__).resolve().parents[2]
    started = time.monotonic()
    try:
        done = subprocess.run(
            [sys.executable, "-c", HANG_SCRIPT, CloudManager.__module__],
            env={
                **os.environ,
                "PYTHONPATH": str(root),
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            capture_output=True,
            text=True,
            timeout=20,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("the interpreter did not exit while a handler hangs")

    assert done.returncode == 0
    assert time.monotonic() - started < 10
    assert "20 booked log lines" in done.stderr


class HangsOnTheTenthLine(logging.Handler):
    def __init__(self, let_go: threading.Event, slow: float = 0.0) -> None:
        super().__init__()
        self.let_go = let_go
        self.slow = slow
        self.hung = threading.Event()
        self.written: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.getMessage() == "L10":
            self.hung.set()
            self.let_go.wait(30)
        time.sleep(self.slow)
        self.written.append(record.getMessage())


@pytest.fixture
def exit_state(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[object]]:
    """The deadline both trees share lives on the main thread: each test starts
    without one. ``logging.shutdown`` is a recorder, so the test never shuts the
    test process's own handlers down."""
    shared = vars(threading.main_thread())
    shared.pop("guard_core_switched_exit_state", None)
    shut_down: list[object] = []
    monkeypatch.setattr(logging, "shutdown", lambda: shut_down.append(1))
    yield shut_down
    shared.pop("guard_core_switched_exit_state", None)


def _a_flood_whose_tenth_line_blocks(
    manager: CloudManager, handler: HangsOnTheTenthLine
) -> None:
    manager.logger.addHandler(handler)
    with manager._switch_lock:
        for i in range(30):
            manager._book_the_line(partial(manager.logger.info, f"L{i}"))
    manager._emit_the_booked_lines()
    assert handler.hung.wait(10)


def test_the_exit_wait_gives_up_on_a_hung_write_bounds_the_shutdown_and_reports(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
    exit_state: list[object],
) -> None:
    manager, _ = _manager()
    let_go = threading.Event()
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(_cloud_switched_read, "_EXIT_WAIT_SECONDS", 1.2)
    _a_flood_whose_tenth_line_blocks(manager, HangsOnTheTenthLine(let_go))

    started = time.monotonic()
    _cloud_switched_read._wait_for_the_hand_off_drains()
    _cloud_switched_read._wait_for_the_hand_off_drains()

    assert time.monotonic() - started < 5
    assert exit_state == [1]
    assert capsys.readouterr().err.count("20 booked log lines") == 2
    let_go.set()
    _finish_the_handed_on_drains(started_threads)
    assert manager._switch_lines == ()


def test_a_shutdown_that_stays_blocked_is_left_behind_and_the_handler_list_emptied(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
    exit_state: list[object],
) -> None:
    manager, _ = _manager()
    let_go = threading.Event()
    handlers: list[object] = [object()]
    monkeypatch.setitem(vars(logging), "_handlerList", handlers)
    monkeypatch.setattr(logging, "shutdown", lambda: let_go.wait(30))
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(_cloud_switched_read, "_EXIT_WAIT_SECONDS", 1.2)
    monkeypatch.setattr(_cloud_switched_read, "_SHUTDOWN_GRACE_SECONDS", 0.2)
    _a_flood_whose_tenth_line_blocks(manager, HangsOnTheTenthLine(let_go))

    _cloud_switched_read._wait_for_the_hand_off_drains()

    assert handlers == []
    assert "20 booked log lines" in capsys.readouterr().err
    let_go.set()
    _finish_the_handed_on_drains(started_threads)


def test_a_slow_but_healthy_handler_finishes_its_write_with_no_error(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
    exit_state: list[object],
) -> None:
    manager, _ = _manager()
    let_go = threading.Event()
    let_go.set()
    handler = HangsOnTheTenthLine(let_go, slow=0.1)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(_cloud_switched_read, "_EXIT_WAIT_SECONDS", 1.1)
    _a_flood_whose_tenth_line_blocks(manager, handler)

    _cloud_switched_read._wait_for_the_hand_off_drains()
    _finish_the_handed_on_drains(started_threads)

    assert "RuntimeError" not in capsys.readouterr().err
    assert handler.written == [f"L{i}" for i in range(30)]
    assert handler.lock is not None
    assert handler.lock.acquire(False)
    handler.lock.release()


def test_the_exit_wait_touches_nothing_when_no_drain_is_running(
    exit_state: list[object],
) -> None:
    started = time.monotonic()

    _cloud_switched_read._wait_for_the_hand_off_drains()

    assert time.monotonic() - started < 1
    assert exit_state == []


RELOAD_SCRIPT = """
import atexit, importlib, sys
module = importlib.import_module(sys.argv[1])
before = atexit._ncallbacks()
registry = module._HANDOFFS
importlib.reload(module)
print(before, atexit._ncallbacks(), registry is module._HANDOFFS)
"""


def test_the_exit_hook_is_registered_once_even_after_a_reload() -> None:
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run(
        [sys.executable, "-c", RELOAD_SCRIPT, _cloud_switched_read.__name__],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    first, second, same_registry = done.stdout.split()
    assert first == second
    assert same_registry == "True"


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


class FailsOnTheTwelfth(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if record.getMessage() == "L12":
            raise RuntimeError("filter failed on L12")
        return True


def _a_flood_whose_twelfth_write_fails(
    manager: CloudManager, started: list[threading.Thread]
) -> None:
    manager.logger.addFilter(FailsOnTheTwelfth())
    with manager._switch_lock:
        for i in range(30):
            manager._book_the_line(partial(manager.logger.info, f"L{i}"))
    manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started)


def test_a_failed_write_in_a_drain_no_caller_waits_for_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
) -> None:
    manager, lines = _manager()
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)

    _a_flood_whose_twelfth_write_fails(manager, started_threads)

    assert hook_calls == []
    assert "filter failed on L12" in capsys.readouterr().err
    assert len(lines.levels) == 29
    assert manager._switch_lines == ()


def test_a_hand_off_drain_reports_one_traceback_to_stderr_when_raise_exceptions_is_set(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    monkeypatch.setattr(logging, "raiseExceptions", True)

    _a_flood_whose_twelfth_write_fails(manager, started_threads)

    seen = capsys.readouterr()
    assert seen.err.count("Traceback (most recent call last)") == 1
    assert seen.out == ""


def test_a_hand_off_drain_writes_nothing_when_raise_exceptions_is_off(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    monkeypatch.setattr(logging, "raiseExceptions", False)

    _a_flood_whose_twelfth_write_fails(manager, started_threads)

    seen = capsys.readouterr()
    assert (seen.out, seen.err) == ("", "")


def test_a_hand_off_drain_writes_nothing_to_stdout_when_there_is_no_stderr(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", None)

    _a_flood_whose_twelfth_write_fails(manager, started_threads)

    assert capsys.readouterr().out == ""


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


class LockThatInterruptsOnce:
    """A lock whose release, once armed, raises KeyboardInterrupt right after the
    lock is free: the interrupt a signal delivers on that bytecode."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.exits = 0
        self.interrupt_at_exit: int | None = None

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        return self._lock.acquire(blocking, timeout)

    def release(self) -> None:
        self._lock.release()

    def __enter__(self) -> bool:
        return self._lock.acquire()

    def __exit__(self, *_: object) -> None:
        self._lock.release()
        self.exits += 1
        if self.exits == self.interrupt_at_exit:
            raise KeyboardInterrupt


@pytest.mark.parametrize("lock_exit", [2, 3, 4, 5])
def test_an_interrupt_at_any_lock_exit_of_a_drain_loses_no_line_and_leaves_it_free(
    monkeypatch: pytest.MonkeyPatch,
    started_threads: list[threading.Thread],
    lock_exit: int,
) -> None:
    manager, _ = _manager()
    lock = LockThatInterruptsOnce()
    monkeypatch.setattr(manager, "_switch_lock", lock)
    written: list[str] = []
    with manager._switch_lock:
        for i in range(3):
            manager._book_the_line(partial(written.append, f"L{i}"))
    lock.interrupt_at_exit = lock.exits + lock_exit

    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()
    with manager._switch_lock:
        manager._book_the_line(partial(written.append, "L3"))
    manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started_threads)

    assert written == ["L0", "L1", "L2", "L3"]
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


def test_an_interrupt_as_the_drain_claims_the_flag_leaves_it_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _ = _manager()
    lock = LockThatInterruptsOnce()
    monkeypatch.setattr(manager, "_switch_lock", lock)
    lock.interrupt_at_exit = 1

    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()

    assert not manager._switch_emitting


def test_an_interrupt_right_after_the_flag_is_set_leaves_it_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, _ = _manager()
    held: dict[str, object | None] = {"claim": None}

    def read(_: object) -> object | None:
        return held["claim"]

    def write(_: object, claim: object | None) -> None:
        held["claim"] = claim
        if claim is not None and not held.get("interrupted"):
            held["interrupted"] = True
            raise KeyboardInterrupt

    monkeypatch.setattr(CloudManager, "_switch_emitting", property(read, write))

    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()

    assert held["claim"] is None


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


class WriteFails(io.StringIO):
    def write(self, text: str) -> int:
        raise RuntimeError("stderr write fails")


class StrFails(Exception):
    def __str__(self) -> str:
        raise ValueError("str fails")


def _closed_stream() -> io.StringIO:
    stream = io.StringIO()
    stream.close()
    return stream


@pytest.mark.parametrize(
    "stderr, error",
    [
        (WriteFails, RuntimeError("boom")),
        (_closed_stream, RuntimeError("boom")),
        (io.StringIO, StrFails("x")),
    ],
    ids=["write-raises", "closed", "str-raises"],
)
def test_a_report_that_cannot_be_written_is_swallowed_and_never_reaches_the_hook(
    monkeypatch: pytest.MonkeyPatch,
    stderr: Callable[[], io.StringIO],
    error: Exception,
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", stderr())

    _cloud_switched_read._report_a_failed_write(error)

    assert hook_calls == []


def test_a_hand_off_drain_whose_stderr_cannot_be_written_never_reaches_the_hook(
    monkeypatch: pytest.MonkeyPatch,
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", WriteFails())

    _a_flood_whose_twelfth_write_fails(manager, started_threads)

    assert hook_calls == []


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


def test_a_line_interrupted_once_is_written_by_the_next_drain_and_never_loops(
    monkeypatch: pytest.MonkeyPatch,
    started_threads: list[threading.Thread],
) -> None:
    manager, _ = _manager()
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", False)
    written: list[str] = []
    calls: list[int] = []

    def interrupted_once() -> None:
        calls.append(1)
        if len(calls) == 1:
            raise KeyboardInterrupt
        written.append("once")

    def always_interrupted() -> None:
        raise SystemExit

    with manager._switch_lock:
        manager._book_the_line(interrupted_once)
        manager._book_the_line(always_interrupted)
        manager._book_the_line(lambda: written.append("last"))

    with pytest.raises(KeyboardInterrupt):
        manager._emit_the_booked_lines()
    _finish_the_handed_on_drains(started_threads)

    assert written == ["once", "last"]
    assert calls == [1, 1]
    assert hook_calls == []
    assert manager._switch_lines == ()
    assert not manager._switch_emitting
