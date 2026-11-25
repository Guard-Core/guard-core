import logging
import os
import re
import signal
import subprocess
import sys
import threading
import uuid
import weakref
from collections.abc import Callable, Iterator
from pathlib import Path
from types import FrameType

import pytest

from guard_core.handlers.cloud_handler import CloudManager
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol
from guard_core.testing import OfflineCloudIpStore
from tests.switch_lock_guard import watching_the_switch_lock

BLOCKING = ["198.51.100.7/32"]
_LOGGERS: list[logging.Logger] = []


class Plain(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(BLOCKING)


class Lines(logging.Handler):
    """Records every level; on the ERROR line it runs ``on_error``."""

    def __init__(self) -> None:
        super().__init__()
        self.levels: list[str] = []
        self.messages: list[str] = []
        self.on_error: Callable[[], None] = lambda: None

    # No handler lock: a handler that holds its lock while it waits would hold every
    # other thread's line behind it, which is the logging module's own behavior and
    # not what these pins measure.
    def acquire(self) -> None:
        pass

    def release(self) -> None:
        pass

    def emit(self, record: logging.LogRecord) -> None:
        self.levels.append(record.levelname)
        self.messages.append(record.getMessage())
        if record.levelno == logging.ERROR:
            self.on_error()


def _manager() -> tuple[CloudManager, Lines]:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.outage.lines.{uuid.uuid4().hex}")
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


def _put(manager: CloudManager, store: CloudIpStoreProtocol) -> None:
    manager._put_the_store_in_force(store, False, switched=True)


def _open(manager: CloudManager, store: CloudIpStoreProtocol) -> None:
    manager._book_the_switched_read(store, ValueError("down"))


def _close(manager: CloudManager, store: CloudIpStoreProtocol) -> None:
    manager._book_the_switched_read(store, None)


def _in_a_thread(act: Callable[[], None]) -> threading.Thread:
    def run() -> None:
        try:
            act()
        except KeyboardInterrupt:
            pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def _finished(thread: threading.Thread) -> bool:
    thread.join(10)
    assert not thread.is_alive(), thread.name
    return not thread.is_alive()


@pytest.mark.parametrize("reenter", ["recover", "replace"])
def test_a_handler_that_calls_back_into_the_manager_never_deadlocks(
    reenter: str,
) -> None:
    manager, lines = _manager()
    store = Plain()
    _put(manager, store)

    def call_back() -> None:
        if reenter == "recover":
            _close(manager, store)
        else:
            _put(manager, Plain())
            manager.switch_store_of_the_serving_app(Plain())

    lines.on_error = call_back
    opener = _in_a_thread(lambda: _open(manager, store))

    assert _finished(opener)
    assert lines.levels == (["ERROR", "INFO"] if reenter == "recover" else ["ERROR"])


def test_5001_outage_flaps_write_one_line_each_way_and_keep_nothing() -> None:
    manager, lines = _manager()
    store = Plain()
    _put(manager, store)

    for _ in range(5001):
        _open(manager, store)
        _close(manager, store)

    assert lines.levels == ["ERROR", "INFO"] * 5001
    assert vars(manager).get("_switch_outage_id") is None
    assert manager._switch_failures == 0
    stash = vars(manager)["_switch_stash"]
    assert not stash._entries
    assert stash._last_unweakable is None


class Slotted:
    """A store that cannot be weakly referenced, and whose finalizer logs."""

    __slots__ = ()
    logger: logging.Logger
    finalized = 0

    async def get(self, provider: str) -> set[str] | None:
        return None

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        pass

    async def clear(self) -> None:
        pass

    def __del__(self) -> None:
        Slotted.finalized += 1
        Slotted.logger.info("an unweakable store was released")


def test_an_unweakable_store_whose_finalizer_logs_is_released_outside_the_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager, lines = _manager()
    Slotted.logger = manager.logger
    Slotted.finalized = 0

    def fail_and_replace_twice() -> None:
        first = Slotted()
        _put(manager, first)
        _open(manager, first)
        del first
        _put(manager, Plain())
        _put(manager, Plain())

    with watching_the_switch_lock(manager, monkeypatch) as watch:
        fail_and_replace_twice()

    assert Slotted.finalized == 1
    assert watch.made_under_the_lock == []
    assert lines.levels.count("INFO") == 1


def test_a_store_released_by_the_replacement_is_freed_when_nothing_holds_it() -> None:
    manager, _ = _manager()
    first = Plain()
    _put(manager, first)
    _open(manager, first)
    alive = weakref.ref(first)
    _put(manager, Plain())
    del first

    assert alive() is None


FORK_SCRIPT = """
import importlib, logging, os, sys, threading, time
manager = importlib.import_module(sys.argv[1]).CloudManager._fresh()
module = importlib.import_module(sys.argv[2])
manager.logger = logging.getLogger("fork")
manager.logger.propagate = False
manager.logger.setLevel(logging.DEBUG)
levels = []

class Lines(logging.Handler):
    def emit(self, record):
        levels.append(record.levelname)

manager.logger.addHandler(Lines())

class Store:
    pass

store = Store()
manager._put_the_store_in_force(store, False, switched=True)
manager._book_the_switched_read(store, ValueError("down"))
parent_lock = manager._switch_lock
manager._switch_lock.acquire()
pid = os.fork()
if pid == 0:
    code = 1
    try:
        fresh_lock = manager._switch_lock is not parent_lock
        forgot = manager in module._SWITCH_MANAGERS
        done = threading.Event()

        def book():
            manager._book_the_switched_read(store, ValueError("again"))
            manager._book_the_switched_read(store, None)
            done.set()

        threading.Thread(target=book, daemon=True).start()
        booked = done.wait(5)
        ok = fresh_lock and forgot and booked and levels == ["ERROR", "ERROR", "INFO"]
        code = 0 if ok else 2
    finally:
        os._exit(code)
manager._switch_lock.release()
_, status = os.waitpid(pid, 0)
print(os.waitstatus_to_exitcode(status))
"""


def test_a_forked_child_gets_a_free_lock_and_no_booked_outage() -> None:
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run(
        [
            sys.executable,
            "-W",
            "ignore::DeprecationWarning",
            "-c",
            FORK_SCRIPT,
            CloudManager.__module__,
            CloudManager.__module__.replace("cloud_handler", "_cloud_switched_read"),
        ],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    assert done.stdout.split() == ["0"]


EXIT_SCRIPT = """
import atexit, importlib, logging, sys, threading, time
handlers_before = list(logging._handlerList)
shutdown_before = logging.shutdown
atexits_before = atexit._ncallbacks()
manager = importlib.import_module(sys.argv[1]).CloudManager._fresh()
manager.logger = logging.getLogger("exit")
manager.logger.propagate = False
manager.logger.setLevel(logging.DEBUG)

class HungFlush(logging.Handler):
    def emit(self, record):
        pass

    def flush(self):
        time.sleep(1.5)

handler = HungFlush()
manager.logger.addHandler(handler)

class Store:
    pass

store = Store()
manager._put_the_store_in_force(store, False, switched=True)
manager._book_the_switched_read(store, ValueError("down"))
manager._book_the_switched_read(store, None)
print(
    atexit._ncallbacks() == atexits_before,
    logging.shutdown is shutdown_before,
    len(logging._handlerList) == len(handlers_before) + 1,
    threading.active_count() == 1,
    flush=True,
)
"""


def test_the_exit_with_a_hung_handler_is_the_one_of_a_process_that_never_switched() -> (
    None
):
    root = Path(__file__).resolve().parents[2]
    started = os.times()
    done = subprocess.run(
        [sys.executable, "-c", EXIT_SCRIPT, CloudManager.__module__],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    assert done.stdout.split() == ["True", "True", "True", "True"]
    assert os.times().elapsed - started.elapsed >= 1.5


def _id_of(message: str) -> str:
    found = re.search(r"outage (\S+),", message)
    assert found is not None, message
    return found.group(1)


def test_an_outage_id_is_unique_across_stores_and_replacements() -> None:
    manager, lines = _manager()
    first, second = Plain(), Plain()
    _put(manager, first)
    _open(manager, first)
    _put(manager, second)
    _open(manager, second)
    _put(manager, first)
    _close(manager, first)

    ids = [_id_of(m) for m in lines.messages]

    assert len(ids) == 3
    assert ids[0] == ids[2]
    assert ids[0] != ids[1]
    assert re.fullmatch(r"[0-9a-f]{6}-[0-9]+", ids[0])
    assert "store Plain" in lines.messages[0]


def test_the_prefix_is_drawn_again_in_the_child_of_a_fork() -> None:
    root = Path(__file__).resolve().parents[2]
    script = (
        "import importlib, os, sys\n"
        "try:\n"
        "    module = importlib.import_module(sys.argv[1])\n"
        "except ImportError:\n"
        "    print('missing')\n"
        "    raise SystemExit(0)\n"
        "parent = module.next_outage_id()\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    child = module.next_outage_id()\n"
        "    same = parent.split('-')[0] == child.split('-')[0]\n"
        "    print('same' if same else 'differ', child.split('-')[1], flush=True)\n"
        "    os._exit(0)\n"
        "os.waitpid(pid, 0)\n"
    )
    done = subprocess.run(
        [
            sys.executable,
            "-W",
            "ignore::DeprecationWarning",
            "-c",
            script,
            CloudManager.__module__.replace("cloud_handler", "_outage_ids"),
        ],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    assert done.stdout.split() == ["differ", "1"]


def test_a_recovery_booked_by_another_thread_carries_the_id_of_its_opening_line() -> (
    None
):
    manager, lines = _manager()
    store = Plain()
    _put(manager, store)
    entered, release = threading.Event(), threading.Event()

    def hold() -> None:
        lines.on_error = lambda: None
        entered.set()
        release.wait(10)

    lines.on_error = hold
    opener = _in_a_thread(lambda: _open(manager, store))
    assert entered.wait(10)
    _close(manager, store)
    release.set()
    assert _finished(opener)

    assert sorted(lines.levels) == ["ERROR", "INFO"]
    assert len({_id_of(m) for m in lines.messages}) == 1


def test_a_raising_handler_is_reported_to_stderr_and_strands_no_other_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", True)
    manager, lines = _manager()
    store = Plain()
    _put(manager, store)
    entered, release = threading.Event(), threading.Event()
    outcome: list[BaseException] = []

    def hold_then_raise() -> None:
        lines.on_error = lambda: None
        entered.set()
        release.wait(10)
        raise RuntimeError("handler bug")

    def open_and_note() -> None:
        try:
            _open(manager, store)
        except RuntimeError as error:
            outcome.append(error)

    lines.on_error = hold_then_raise
    opener = threading.Thread(target=open_and_note, daemon=True)
    opener.start()
    assert entered.wait(10)
    _close(manager, store)
    assert lines.levels == ["ERROR", "INFO"]
    release.set()
    assert _finished(opener)

    assert outcome == []
    assert "handler bug" in capsys.readouterr().err


def test_a_real_signal_storm_leaves_no_state_that_silences_a_later_outage() -> None:
    manager, lines = _manager()
    armed = [False]

    def interrupt(_signum: int, frame: FrameType | None) -> None:
        # only code of the engine is interrupted: a tracer or the test runner that
        # a signal lands in is not what this pin measures
        if armed[0] and frame is not None and "guard_core" in frame.f_code.co_filename:
            armed[0] = False
            raise KeyboardInterrupt

    previous = signal.signal(signal.SIGALRM, interrupt)
    try:
        signal.setitimer(signal.ITIMER_REAL, 0.0003, 0.0003)
        for _ in range(300):
            if manager._switch_lock.locked():
                # an asynchronous interrupt between the acquire and the body of a
                # ``with`` leaves any lock held, the engine's and the standard
                # library's alike: that manager is done, as it is on v4.4.0
                manager, lines = _manager()
            store = Plain()
            _put(manager, store)
            before = len(lines.levels)
            armed[0] = True
            try:
                _open(manager, store)
                if not manager._switch_lock.locked():
                    _close(manager, store)
            except KeyboardInterrupt:
                pass
            finally:
                armed[0] = False
            if len(lines.levels) - before == 2:
                assert lines.levels[before:] == ["ERROR", "INFO"]
                assert len({_id_of(m) for m in lines.messages[before:]}) == 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)
    if manager._switch_lock.locked():
        manager, lines = _manager()
    last = Plain()
    _put(manager, last)
    start = len(lines.levels)
    _open(manager, last)
    _close(manager, last)

    assert lines.levels[start:] == ["ERROR", "INFO"]
