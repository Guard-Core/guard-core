import threading
from time import monotonic

REDIS_RECONNECT_WINDOW_SECONDS = 5
_FIRST_WINDOW_SECONDS = 0.25
_MAX_DOUBLINGS = 16


class RedisReconnectGate:
    """Single-flight reconnect with an adaptive backoff. After a failed attempt nobody
    enters until the window passes; when it opens exactly one caller enters and every
    other caller is refused at once. The claim is a non-blocking acquire, so it is
    atomic for coroutines and for threads alike and never waits.

    The window after the n-th consecutive failure is
    ``min(5, max(0.25 * 2 ** (n - 1), 2 * attempt_seconds))``: a blip recovers within
    0.25 s, a sustained refusal settles at one attempt per 5 s, and an attempt that
    itself hangs for seconds waits the full 5 s."""

    def __init__(self) -> None:
        self._claim = threading.Lock()
        self._not_before = 0.0
        self._failures = 0
        self._began = 0.0
        self._reported = False
        self._report_lock = threading.Lock()

    def enter(self) -> bool:
        now = monotonic()
        if now < self._not_before:
            return False
        if not self._claim.acquire(blocking=False):
            return False
        self._began = now
        return True

    def leave(self, connected: bool) -> bool:
        """Close the attempt; True when it is the first success after failures."""
        now = monotonic()
        recovered = connected and self._failures > 0
        if connected:
            if recovered:
                with self._report_lock:
                    self._reported = False
            self._failures = 0
            self._not_before = 0.0
        else:
            self._failures += 1
            doubling = _FIRST_WINDOW_SECONDS * 2 ** min(
                self._failures - 1, _MAX_DOUBLINGS
            )
            window = max(doubling, 2 * (now - self._began))
            self._not_before = now + min(REDIS_RECONNECT_WINDOW_SECONDS, window)
        self._claim.release()
        return recovered

    def reset_after_fork(self) -> None:
        """A forked child has none of the parent's threads: a claim one of them held
        stays held for good. The child gets a free claim and an open window, never a
        release of the parent's lock."""
        self._claim = threading.Lock()
        self._report_lock = threading.Lock()
        self._not_before = 0.0

    def report_due(self) -> bool:
        """True once per outage: the first failure after a success. The caller
        reports it (log line, event) only when it is. Runs on the failure path only,
        under a lock of its own (never the claim), so threads report once."""
        with self._report_lock:
            if self._reported:
                return False
            self._reported = True
            return True

    def report_ended(self) -> bool:
        """True for the first success after a reported failure, once: the caller
        logs the recovery, and the next outage reports again. Runs on connect only."""
        with self._report_lock:
            ended = self._reported
            self._reported = False
            return ended
