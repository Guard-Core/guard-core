"""A runtime guard for the switch lock: while a thread holds it, any log record
created or handled (any logger, any level, any module) and any warning issued, by
any binding of the warning functions, is recorded with the call site that made it.
It also records which function took the lock, so a test can tell that every
acquisition was driven."""

import logging
import os
import sys
import threading
import traceback
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field

import pytest


class TrackedLock:
    """A non-reentrant lock that knows which thread holds it and which functions
    took it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.owner: int | None = None
        self.taken_by: set[str] = set()

    def _take(self, blocking: bool, timeout: float, depth: int) -> bool:
        taken = self._lock.acquire(blocking, timeout)
        if taken:
            self.owner = threading.get_ident()
            self.taken_by.add(sys._getframe(depth).f_code.co_name)
        return taken

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        return self._take(blocking, timeout, 2)

    def release(self) -> None:
        self.owner = None
        self._lock.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def held_by_this_thread(self) -> bool:
        return self.owner == threading.get_ident()

    def __enter__(self) -> bool:
        return self._take(True, -1, 2)

    def __exit__(self, *_: object) -> None:
        self.release()


@dataclass
class Watch:
    made_under_the_lock: list[str] = field(default_factory=list)
    taken_by: set[str] = field(default_factory=set)


_STDLIB_NOISE = (
    os.path.dirname(logging.__file__),
    os.path.dirname(warnings.__file__) + os.sep + "_py_warnings",
    warnings.__file__,
    __file__,
)


def _call_site(what: str) -> str:
    frames = traceback.extract_stack()
    ours = [f for f in frames if "guard_core" in f.filename]
    outside = [f for f in frames if not f.filename.startswith(_STDLIB_NOISE)]
    site = (ours or outside or frames)[-1]
    return (
        f"{what} at {site.filename.split('guard_core')[-1]}:{site.lineno} {site.name}"
    )


def record_started_threads(monkeypatch: pytest.MonkeyPatch) -> list[threading.Thread]:
    """Every thread started from now on, for a test to join."""
    started: list[threading.Thread] = []
    real_start = threading.Thread.start

    def start(self: threading.Thread) -> None:
        real_start(self)
        started.append(self)

    monkeypatch.setattr(threading.Thread, "start", start)
    return started


def join_all(started: list[threading.Thread]) -> None:
    joined = 0
    while joined < len(started):
        started[joined].join(10)
        assert not started[joined].is_alive()
        joined += 1


@contextmanager
def watching_the_switch_lock(
    manager: object, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Watch]:
    """Swap the manager's lock for a tracked one and report every log record, log
    handling or warning made while the current thread holds it."""
    lock = TrackedLock()
    monkeypatch.setattr(manager, "_switch_lock", lock, raising=False)
    watch = Watch(taken_by=lock.taken_by)

    def note(what: str) -> None:
        if lock.held_by_this_thread():
            watch.made_under_the_lock.append(_call_site(what))

    real_enabled: Callable[..., bool] = logging.Logger.isEnabledFor
    real_logger_handle: Callable[..., None] = logging.Logger.handle
    real_handler_handle: Callable[..., bool] = logging.Handler.handle
    real_factory: Callable[..., logging.LogRecord] = logging.getLogRecordFactory()

    def enabled_for(self: logging.Logger, level: int) -> bool:
        note(f"log call on {self.name!r}")
        return real_enabled(self, level)

    def logger_handle(self: logging.Logger, record: logging.LogRecord) -> None:
        note(f"log record handled by {self.name!r}")
        real_logger_handle(self, record)

    def handler_handle(self: logging.Handler, record: logging.LogRecord) -> bool:
        note(f"log record handled by {type(self).__name__}")
        return real_handler_handle(self, record)

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        note("log record")
        return real_factory(*args, **kwargs)

    monkeypatch.setattr(logging.Logger, "isEnabledFor", enabled_for)
    monkeypatch.setattr(logging.Logger, "handle", logger_handle)
    monkeypatch.setattr(logging.Handler, "handle", handler_handle)
    logging.setLogRecordFactory(factory)
    real_show: Callable[..., None] = warnings.showwarning

    def show(*args: object, **kwargs: object) -> None:
        if lock.held_by_this_thread():
            note("warning")
        else:
            real_show(*args, **kwargs)

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("always")
            monkeypatch.setattr(warnings, "showwarning", show)
            yield watch
    finally:
        logging.setLogRecordFactory(real_factory)
