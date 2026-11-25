import contextlib
import os
import threading
import weakref
from collections.abc import Callable

from guard_core.sync._utils.sampling import PerApp
from guard_core.sync.handlers._outage_ids import next_outage_id

# A forked child has none of the parent's threads: the lock one of them held stays
# held for good, so every watch gets a new lock.
_WATCHES: "weakref.WeakSet[OutageWatch]" = weakref.WeakSet()


class _Outage:
    def __init__(self) -> None:
        self.down = False
        self.id: str | None = None

    def clear(self) -> None:
        self.down = False
        self.id = None


class OutageWatch:
    """Which failure opens a Redis outage and which success ends it, per app.

    ``opened`` is true for the first failure after a success, so a caller logs the
    outage once however many requests fail during it; ``ended`` is true for the first
    success after that failure, so it logs the recovery once. A caller skips
    ``ended`` while ``outages``, how many apps are in an outage, is zero.
    """

    def __init__(self, kind: str) -> None:
        self._outages: PerApp[_Outage] = PerApp(f"redis_outage:{kind}", _Outage)
        self._lock = threading.Lock()
        _WATCHES.add(self)
        # shortcut: an app freed during an outage leaves the count above zero, so
        # later successes look their app up; correct, a little slower, until restart.
        self.outages = 0

    def opened(self, config: object) -> bool:
        outage = self._outages.for_app(config)
        with self._lock:
            if outage.down:
                return False
            outage.down = True
            self.outages += 1
            return True

    def ended(self, config: object) -> bool:
        if not self.outages:
            return False
        outage = self._outages.for_app(config)
        with self._lock:
            if not outage.down:
                return False
            outage.down = False
            self.outages -= 1
            return True

    def report_open(self, config: object, line: Callable[[str], None]) -> None:
        """``opened``; the line of the outage it opens is written right after the
        lock is released, by this thread, with the outage id (``next_outage_id``)
        the closing line will carry."""
        outage = self._outages.for_app(config)
        with self._lock:
            if outage.down:
                return
            outage.down = True
            outage.id = outage_id = next_outage_id()
            self.outages += 1
        line(outage_id)

    def report_end(self, config: object, line: Callable[[str], None]) -> None:
        """``ended``; the closing line carries the id of the opening line."""
        if not self.outages:
            return
        outage = self._outages.for_app(config)
        with self._lock:
            if not outage.down:
                return
            outage.down = False
            outage_id, outage.id = outage.id, None
            self.outages -= 1
        line(outage_id or "unknown")

    def reset(self) -> None:
        """Forget every app's outage and the count: for a test fixture, so a file that
        leaves an outage open leaves nothing to the next, and for a forked child, which
        inherits the parent's open outages and must not write the parent's recovery."""
        with self._lock:
            for outage in self._outages.tables():
                outage.clear()
            self.outages = 0

    def _forget_the_parents_lock(self) -> None:
        self._lock = threading.Lock()


def _forget_the_locks_and_outages_of_the_parent() -> None:
    # Every OutageWatch registers itself here, so a kind added later is reset too.
    for watch in tuple(_WATCHES):
        watch._forget_the_parents_lock()
        watch.reset()


with contextlib.suppress(AttributeError):
    os.register_at_fork(after_in_child=_forget_the_locks_and_outages_of_the_parent)
