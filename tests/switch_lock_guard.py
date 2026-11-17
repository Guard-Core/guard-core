"""A runtime guard for the switch lock: while a thread holds it, any log record
created (any logger, any level, any module) and any warning issued is recorded
with the guard_core call site that made it."""

import logging
import threading
import traceback
import warnings
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import pytest


class TrackedLock:
    """A non-reentrant lock that knows which thread holds it."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.owner: int | None = None

    def acquire(self, blocking: bool = True, timeout: float = -1) -> bool:
        taken = self._lock.acquire(blocking, timeout)
        if taken:
            self.owner = threading.get_ident()
        return taken

    def release(self) -> None:
        self.owner = None
        self._lock.release()

    def locked(self) -> bool:
        return self._lock.locked()

    def held_by_this_thread(self) -> bool:
        return self.owner == threading.get_ident()

    def __enter__(self) -> bool:
        return self.acquire()

    def __exit__(self, *_: object) -> None:
        self.release()


def _call_site(what: str) -> str:
    frames = [f for f in traceback.extract_stack() if "guard_core" in f.filename]
    site = frames[-1] if frames else traceback.extract_stack()[-3]
    return (
        f"{what} at {site.filename.split('guard_core')[-1]}:{site.lineno} {site.name}"
    )


@contextmanager
def watching_the_switch_lock(
    manager: object, monkeypatch: pytest.MonkeyPatch
) -> Iterator[list[str]]:
    """Swap the manager's lock for a tracked one and report, in the yielded list,
    every log record or warning created while the current thread holds it."""
    lock = TrackedLock()
    monkeypatch.setattr(manager, "_switch_lock", lock, raising=False)
    found: list[str] = []

    def note(what: str) -> None:
        if lock.held_by_this_thread():
            found.append(_call_site(what))

    real_enabled: Callable[..., bool] = logging.Logger.isEnabledFor
    real_factory: Callable[..., logging.LogRecord] = logging.getLogRecordFactory()
    real_warn: Callable[..., None] = warnings.warn
    real_warn_explicit: Callable[..., None] = warnings.warn_explicit

    def enabled_for(self: logging.Logger, level: int) -> bool:
        note(f"log call on {self.name!r}")
        return real_enabled(self, level)

    def factory(*args: object, **kwargs: object) -> logging.LogRecord:
        note("log record")
        return real_factory(*args, **kwargs)

    def warn(*args: object, **kwargs: object) -> None:
        note("warning")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            real_warn(*args, **kwargs)

    def warn_explicit(*args: object, **kwargs: object) -> None:
        note("warning")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            real_warn_explicit(*args, **kwargs)

    monkeypatch.setattr(logging.Logger, "isEnabledFor", enabled_for)
    monkeypatch.setattr(warnings, "warn", warn)
    monkeypatch.setattr(warnings, "warn_explicit", warn_explicit)
    logging.setLogRecordFactory(factory)
    try:
        yield found
    finally:
        logging.setLogRecordFactory(real_factory)
