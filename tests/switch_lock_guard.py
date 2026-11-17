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

import _pytest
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
    os.path.dirname(_pytest.__file__),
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


_HANDLER_CALLS = ("emit", "handle")


def _handler_classes() -> list[type]:
    found: list[type] = []
    pending = [logging.Handler]
    while pending:
        for sub in pending.pop().__subclasses__():
            found.append(sub)
            pending.append(sub)
    return found


@contextmanager
def watching_the_switch_lock(
    manager: object, monkeypatch: pytest.MonkeyPatch
) -> Iterator[Watch]:
    """Swap the manager's lock for a tracked one and report every log record, log
    handling, handler call or warning made while the current thread holds it.
    Every hook is put back when the ``with`` exits, on a normal exit and on an
    exception, not when the test's monkeypatch is torn down."""
    lock = TrackedLock()
    watch = Watch(taken_by=lock.taken_by)

    def note(what: str) -> None:
        if lock.held_by_this_thread():
            watch.made_under_the_lock.append(_call_site(what))

    real_enabled: Callable[..., bool] = logging.Logger.isEnabledFor
    real_logger_handle: Callable[..., None] = logging.Logger.handle
    real_factory: Callable[..., logging.LogRecord] = logging.getLogRecordFactory()
    real_show: Callable[..., None] = warnings.showwarning

    def enabled_for(self: logging.Logger, level: int) -> bool:
        note(f"log call on {self.name!r}")
        return real_enabled(self, level)

    def logger_handle(self: logging.Logger, record: logging.LogRecord) -> None:
        note(f"log record handled by {self.name!r}")
        real_logger_handle(self, record)

    def handler_attribute(self: logging.Handler, name: str) -> object:
        # Every call of a handler goes through an attribute lookup, whatever the
        # subclass overrides: a wrapper of ``Handler.emit`` or ``Handler.handle``
        # would miss the ones that override them without calling super.
        if name in _HANDLER_CALLS:
            note(f"log handler {name} of {type(self).__name__}")
        return object.__getattribute__(self, name)

    def wrapped(cls: type, name: str, original: Callable[..., object]) -> object:
        # A subclass that defines its own ``__getattribute__`` skips the hook
        # above, so the ``emit`` and ``handle`` each subclass defines are wrapped
        # as well.
        def call(self: object, *args: object, **kwargs: object) -> object:
            note(f"log handler {name} of {cls.__name__}")
            return original(self, *args, **kwargs)

        return call

    real_call_handlers: Callable[..., None] = logging.Logger.callHandlers

    def call_handlers(self: logging.Logger, record: logging.LogRecord) -> None:
        # Objects that are no ``Handler`` (a duck-typed one) are reached only here.
        chain: list[logging.Handler] = []
        logger: logging.Logger | None = self
        while logger is not None:
            chain.extend(logger.handlers)
            logger = logger.parent if logger.propagate else None
        if chain:
            note(f"log handlers called by {self.name!r}")
        real_call_handlers(self, record)

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        note("log record")
        return real_factory(*args, **kwargs)

    def show(*args: object, **kwargs: object) -> None:
        if lock.held_by_this_thread():
            note("warning")
        else:
            real_show(*args, **kwargs)

    with monkeypatch.context() as hooks, warnings.catch_warnings():
        hooks.setattr(manager, "_switch_lock", lock, raising=False)
        hooks.setattr(logging.Logger, "isEnabledFor", enabled_for)
        hooks.setattr(logging.Logger, "handle", logger_handle)
        hooks.setattr(logging.Logger, "callHandlers", call_handlers)
        for cls in _handler_classes():
            for name in _HANDLER_CALLS:
                if name in vars(cls):
                    hooks.setattr(cls, name, wrapped(cls, name, vars(cls)[name]))
        type.__setattr__(logging.Handler, "__getattribute__", handler_attribute)
        logging.setLogRecordFactory(factory)
        warnings.simplefilter("always")
        hooks.setattr(warnings, "showwarning", show)
        try:
            yield watch
        finally:
            logging.setLogRecordFactory(real_factory)
            type.__delattr__(logging.Handler, "__getattribute__")
