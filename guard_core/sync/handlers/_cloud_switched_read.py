import atexit
import contextlib
import logging
import sys
import threading
import time
import traceback
import types
import weakref
from collections.abc import Callable, Collection
from functools import partial
from typing import TYPE_CHECKING

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.sync.handlers._cloud_provider_registry import (
    _bare_provider_names,
    _decode_cached,
)
from guard_core.sync.handlers._retry_cadence import retry_delay_seconds
from guard_core.sync.protocols.cloud_ip_store_protocol import SyncCloudIpStoreProtocol

# The most lines one caller writes in a drain; a store books two lines at most
# (an outage and its recovery), so only a flood of switches reaches it.
_LINES_PER_DRAIN = 8

# How long the interpreter waits in all at exit for the lines a hand-off drain
# still has to write, for both trees together: the drains get the first part and
# a bounded ``logging.shutdown`` the last second. It is the bound a request waits
# for a switched read, so exit never holds longer than one request would; a
# handler that writes a line in 20 ms clears the 30 lines of a flood (0.6 s)
# well inside it.
_EXIT_WAIT_SECONDS = 5.0
_SHUTDOWN_GRACE_SECONDS = 1.0
_EXIT_STATE_KEY = "guard_core_switched_exit_state"

# A reload of this module runs it again in the same namespace: the registry and
# the exit hook (which reads its names from that namespace) stay single.
_HANDOFFS: dict[threading.Thread, "SwitchedReads"] = globals().get("_HANDOFFS", {})


def _report_a_failed_write(error: BaseException) -> None:
    """Report a failed write as ``logging.Handler.handleError`` reports a failed
    emit: to stderr, only when ``logging.raiseExceptions`` is set and there is a
    stderr. Unlike ``handleError`` it also swallows every failure of the report
    itself (a stderr whose write raises, a closed stderr): a drain no caller waits
    for never raises and never reaches ``threading.excepthook``."""
    if logging.raiseExceptions and sys.stderr:
        with contextlib.suppress(Exception):
            traceback.print_exception(error, file=sys.stderr)


def _live_hand_offs() -> list[tuple[threading.Thread, "SwitchedReads"]]:
    return [(t, m) for t, m in list(_HANDOFFS.items()) if t.is_alive()]


def _shut_logging_down_within_the_grace() -> None:
    """``logging.shutdown`` takes every handler's lock and a handler whose write
    hangs holds its own, so it runs on a daemon thread. A handler that is merely
    slow finishes its write and the shutdown goes through. When the thread is
    still blocked after the grace it is left behind and the list of handlers is
    emptied, so the ``logging.shutdown`` the interpreter runs next (an exit
    callback cannot be unregistered from inside another on every Python version)
    does not wait on the same lock."""
    shutdown = threading.Thread(target=logging.shutdown, daemon=True)
    shutdown.start()
    shutdown.join(_SHUTDOWN_GRACE_SECONDS)
    if shutdown.is_alive():
        vars(logging)["_handlerList"].clear()


def _wait_for_the_hand_off_drains() -> None:
    """Wait for the hand-off drains of this tree up to a deadline shared by both
    trees; when one still runs, bound ``logging.shutdown`` once and report how many
    lines are left unwritten. Nothing is touched when no drain is running, so a
    handler that hangs in ``flush`` or ``close`` holds the exit as it does in a
    process that never switched a store."""
    state = vars(threading.main_thread()).setdefault(
        _EXIT_STATE_KEY,
        types.SimpleNamespace(
            deadline=time.monotonic() + _EXIT_WAIT_SECONDS - _SHUTDOWN_GRACE_SECONDS,
            shut_down=False,
        ),
    )
    hung = _live_hand_offs()
    while hung and time.monotonic() < state.deadline:
        hung[0][0].join(state.deadline - time.monotonic())
        hung = _live_hand_offs()
    if not hung:
        return
    if not state.shut_down:
        state.shut_down = True
        _shut_logging_down_within_the_grace()
    hung = _live_hand_offs()
    if hung:
        managers = {id(m): m for _, m in hung}
        unwritten = sum(len(m._switch_lines) for m in managers.values())
        _report_a_failed_write(
            TimeoutError(
                f"{unwritten} booked log lines of the switched cloud IP store were "
                f"not written: a log handler did not return within "
                f"{_EXIT_WAIT_SECONDS:g} seconds at exit"
            )
        )


if not globals().get("_EXIT_HOOK_REGISTERED"):
    atexit.register(_wait_for_the_hand_off_drains)
    _EXIT_HOOK_REGISTERED = True


class _RetryStash:
    """The retry state of stores that are no longer in force, each held by a weak
    reference to its store: a store put back finds its state again, a store nobody
    holds any more releases it. A store that cannot be weakly referenced keeps
    none, except the one replaced last, which is held strongly until the next
    replacement."""

    def __init__(self) -> None:
        self._entries: dict[int, tuple[weakref.ref[object], int, float]] = {}
        self._last_unweakable: tuple[object, int, float] | None = None

    def keep(self, store: object, failures: int, retry_at: float) -> None:
        """Called at every replacement: the store replaced now is the only one
        held strongly, and only when it cannot be weakly referenced."""
        self._last_unweakable = None
        if store is None or not failures:
            return
        key = id(store)
        try:
            ref = weakref.ref(store, partial(self._forget, key))
        except TypeError:
            self._last_unweakable = (store, failures, retry_at)
            return
        self._entries[key] = (ref, failures, retry_at)

    def take(self, store: object) -> tuple[int, float] | None:
        last = self._last_unweakable
        if last is not None and last[0] is store:
            self._last_unweakable = None
            return last[1], last[2]
        entry = self._entries.pop(id(store), None)
        if entry is None or entry[0]() is not store:
            return None
        return entry[1], entry[2]

    def _forget(self, key: int, ref: weakref.ref[object]) -> None:
        entry = self._entries.get(key)
        if entry is not None and entry[0] is ref:
            self._entries.pop(key, None)


class SwitchedReads:
    """The read of a store assigned while the app runs: one read in flight per
    event loop, a total wait bound, a retry cadence after a failure, and one log
    line per outage and per recovery. ``CloudManager`` is the only subclass."""

    _store: SyncCloudIpStoreProtocol | None
    _redis_store_is_the_engines: bool
    logger: logging.Logger
    ip_ranges: dict
    network_regions: dict
    store_switched: bool
    _switch_read: tuple[threading.Event, object, float, list[Exception]] | None = None
    _switch_lock: threading.Lock
    _switch_failures: int = 0
    _switch_lines: tuple[Callable[[], None], ...] = ()
    _switch_emitting: object | None = None
    _switch_interrupted: object | None = None
    _switch_retry_at: float = 0.0
    _switch_retry_store: object = None
    # How long, counted from the start of the read of a switched store, requests
    # wait for it. One read is one get per blocked provider (six at most), so a
    # healthy store answers well inside this; once a read is older than this,
    # requests no longer wait and are judged on the ranges the app serves.
    _SWITCH_READ_BOUND_SECONDS = 5.0

    if TYPE_CHECKING:

        def _store_of_the_app_in_force(
            self, store: SyncCloudIpStoreProtocol
        ) -> SyncCloudIpStoreProtocol: ...

        def _reraise_missing_downloader(self, error: Exception) -> None: ...

        def _warn_unusable_cache(self, provider: str, entries: set[str]) -> None: ...

        def _refresh_from_store_or_providers(
            self, providers: Collection[str], ttl: int, read_only: bool = False
        ) -> None: ...

    def adopt_switched_store_read(self, providers: Collection[str]) -> None:
        """Read the snapshot of a store assigned while the app runs, for the
        requests that need ranges, whatever the old store had loaded. One read
        runs in its own thread that every concurrent request waits on through an
        Event, so none of them is judged on the old ranges while it is in flight.
        The backoff check and the start of a read share one lock with the booking
        of the read's outcome, so no thread starts a second read inside a retry
        window. The flag is cleared only by a read that succeeded. A store that has
        no downloader is raised to every request waiting on the read, as on the
        regular path. Past the bound a request is judged on the ranges the app
        already serves, or on fail_secure when it has none, and the next request
        retries. The fetch, when the snapshot is missing, stays with the regular
        refresh."""

        with self._switch_lock:
            if self._switched_store_read_is_backing_off():
                return
            read = self._switch_read
            if read is None or read[0].is_set() or read[1] is not self._store:
                finished = threading.Event()
                read = self._switch_read = (finished, self._store, time.monotonic(), [])
                threading.Thread(
                    target=self._read_the_switched_store,
                    args=(providers, finished, read[3]),
                    daemon=True,
                ).start()
        left = self._SWITCH_READ_BOUND_SECONDS - (time.monotonic() - read[2])
        if left > 0:
            read[0].wait(timeout=left)
        if read[3] and self._store is read[1]:
            raise read[3][0]

    def _switched_store_read_is_backing_off(self) -> bool:
        return (
            self._switch_retry_store is self._store
            and time.monotonic() < self._switch_retry_at
        )

    def _read_the_switched_store(
        self,
        providers: Collection[str],
        finished: threading.Event,
        missing_downloader: list[Exception],
    ) -> None:
        store = self._store
        error: Exception | None = None
        try:
            try:
                if store is not None:
                    self._refresh_from_store_or_providers(providers, 0, read_only=True)
            except Exception as e:
                error = e
            try:
                raised = self._book_the_switched_read(store, error)
            except Exception as e:
                _report_a_failed_write(e)
            else:
                if raised is not None:
                    missing_downloader.append(raised)
        finally:
            finished.set()

    def _book_the_switched_read(
        self, store: object, error: Exception | None
    ) -> Exception | None:
        """Book the outcome of a read of ``store`` under the lock, nothing when it
        was replaced meanwhile. A store with no downloader is no outage: its error
        is returned for the requests waiting on the read to raise, as on the
        regular path. The log lines are written after the lock is released, so a
        log handler that calls back into the manager cannot deadlock on it."""
        with self._switch_lock:
            if self._store is not store:
                return None
            if isinstance(error, DownloaderNotInstalledError):
                return error
            if error is None:
                self.store_switched = False
                failed = self._count_the_recovery(store)
                if failed:
                    self._book_the_line(
                        partial(self._note_switched_read_recovered, failed)
                    )
            elif self._count_the_failure(store):
                self._book_the_line(partial(self._note_switched_read_failure, error))
        self._emit_the_booked_lines()
        return None

    def _book_the_line(self, line: Callable[[], None]) -> None:
        self._switch_lines = (*self._switch_lines, line)

    def _emit_the_booked_lines(self) -> None:
        """Write the booked lines in the order they were booked, with no lock held:
        one thread drains at a time, and a line booked meanwhile, by another thread
        or by a log handler that calls back, is written by that drain. A line whose
        write raises never strands the ones behind it: the first failure of the
        lines this caller wrote is raised to it once its part is done. One caller
        writes at most ``_LINES_PER_DRAIN`` lines; what is left, and what an
        interrupt left, goes to a new drain on its own thread. A failed write in
        that drain has no caller to receive it, so it is reported as a failed emit
        is (``_report_a_failed_write``) and never reaches ``threading.excepthook``.

        The drain owns a token that is its claim on the flag, and a line leaves
        the queue only after it was written: an interrupt at any point frees the
        flag if the drain holds it and loses no line (a line interrupted after its
        write and before it left the queue is written once more)."""
        token = object()
        try:
            with self._switch_lock:
                if self._switch_emitting is not None:
                    return
                self._switch_emitting = token
            failure = self._write_the_booked_lines(token)
        except BaseException:
            self._end_this_drain(token)
            raise
        if failure is not None:
            raise failure

    def _write_the_booked_lines(self, token: object) -> Exception | None:
        failure: Exception | None = None
        for _ in range(_LINES_PER_DRAIN):
            line = self._first_booked_line(token)
            if line is None:
                return failure
            try:
                line()
            except Exception as e:
                failure = failure if failure is not None else e
            except BaseException:
                self._keep_an_interrupted_line_once(line)
                raise
            self._drop_the_first_booked_line(line)
        self._end_this_drain(token)
        return failure

    def _first_booked_line(self, token: object) -> Callable[[], None] | None:
        with self._switch_lock:
            if not self._switch_lines:
                if self._switch_emitting is token:
                    self._switch_emitting = None
                return None
            return self._switch_lines[0]

    def _drop_the_first_booked_line(self, line: Callable[[], None]) -> None:
        with self._switch_lock:
            self._remove_the_first_booked_line(line)

    def _remove_the_first_booked_line(self, line: Callable[[], None]) -> None:
        if self._switch_lines and self._switch_lines[0] is line:
            self._switch_lines = self._switch_lines[1:]

    def _keep_an_interrupted_line_once(self, line: Callable[[], None]) -> None:
        """An interrupt cannot be told apart from one that hit before the line
        started, so the line stays queued and the next drain writes it; one that is
        interrupted again is dropped, so a line that always raises one never loops."""
        with self._switch_lock:
            if self._switch_interrupted is line:
                self._switch_interrupted = None
                self._remove_the_first_booked_line(line)
            else:
                self._switch_interrupted = line

    def _end_this_drain(self, token: object) -> None:
        """Give up the claim if the drain holds it, and give what is queued to a
        drain on its own thread."""
        with self._switch_lock:
            if self._switch_emitting is not token:
                return
            self._switch_emitting = None
            left = bool(self._switch_lines)
        if left:
            self._start_a_drain_with_no_caller()

    def _start_a_drain_with_no_caller(self) -> None:
        """A daemon thread, so a handler that never returns cannot hold the
        interpreter's exit; ``_wait_for_the_hand_off_drains`` waits for the lines
        at exit, up to ``_EXIT_WAIT_SECONDS``."""
        thread = threading.Thread(
            target=self._drain_and_report_a_failed_write, daemon=True
        )
        _HANDOFFS[thread] = self
        thread.start()

    def _drain_and_report_a_failed_write(self) -> None:
        try:
            self._emit_the_booked_lines()
        except BaseException as e:
            _report_a_failed_write(e)
        finally:
            _HANDOFFS.pop(threading.current_thread(), None)

    def _count_the_failure(self, store: object) -> bool:
        """Count a failed read of a switched store, retried on the cadence of a
        failed range fetch; True when it opens an outage. A failure of the same
        store inside its open retry window is the same outage: not counted again."""
        if (
            self._switch_retry_store is store
            and time.monotonic() < self._switch_retry_at
        ):
            return False
        if self._switch_retry_store is not store:
            self._switch_failures = 0
        first = not self._switch_failures
        self._switch_failures += 1
        self._switch_retry_store = store
        self._switch_retry_at = time.monotonic() + retry_delay_seconds(
            self._switch_failures
        )
        return first

    def _count_the_recovery(self, store: object) -> int:
        """The failed attempts that belong to ``store``: a count kept for a store
        since replaced is no attempt of this one."""
        failed = self._switch_failures if self._switch_retry_store is store else 0
        self._switch_failures = 0
        self._switch_retry_at = 0.0
        return failed

    def _note_switched_read_failure(self, error: Exception | None) -> None:
        self.logger.error(f"Failed to read the switched cloud IP store: {error}")

    def _note_switched_read_recovered(self, failed_attempts: int) -> None:
        self.logger.info(
            "The switched cloud IP store was read again after "
            f"{failed_attempts} failed attempts"
        )

    def _put_the_store_in_force(
        self,
        store: SyncCloudIpStoreProtocol | None,
        is_the_engines_redis_store: bool,
        switched: bool = False,
    ) -> None:
        """The one writer of the store in force: under the lock, so a booking or an
        adoption that checked the old store never lands on the new one."""
        with self._switch_lock:
            replaced = self._store
            self._store = store
            self._redis_store_is_the_engines = is_the_engines_redis_store
            if switched:
                self.store_switched = True
            if replaced is not store:
                self._hand_the_retry_state_to(store)
            self._drop_the_reads_of_other_stores(store)

    _switch_stash: _RetryStash | None = None

    def _hand_the_retry_state_to(self, store: object) -> None:
        """Each store keeps its own retry state: the one in force is held here, the
        state of a replaced store goes to a weak stash and comes back when that
        store is put again."""
        stash = self._switch_stash = self._switch_stash or _RetryStash()
        kept = stash.take(store)
        stash.keep(
            self._switch_retry_store, self._switch_failures, self._switch_retry_at
        )
        self._switch_retry_store = store if kept else None
        self._switch_failures, self._switch_retry_at = kept or (0, 0.0)

    def _drop_the_reads_of_other_stores(self, store: object) -> None:
        if self._switch_read is not None and self._switch_read[1] is not store:
            self._switch_read = None

    def _keep_the_provider_known_if_the_store_read_is_in_force(
        self, read_of: SyncCloudIpStoreProtocol, provider: str
    ) -> bool:
        with self._switch_lock:
            if self._store is not read_of:
                return False
            if provider not in self.ip_ranges:
                self.ip_ranges[provider] = set()
            return True

    def _adopt_if_the_store_read_is_in_force(
        self, read_of: SyncCloudIpStoreProtocol, provider: str, cached: set[str] | None
    ) -> bool:
        with self._switch_lock:
            if self._store is not read_of:
                return False
            adopted = self._adopt_cached_ranges_unlogged(provider, cached)
        if not adopted and cached is not None:
            self._warn_unusable_cache(provider, cached)
        return True

    def _adopt_cached_ranges_unlogged(
        self, provider: str, cached: set[str] | None
    ) -> bool:
        if not cached:
            return False
        try:
            nets, regions = _decode_cached(cached)
        except ValueError:
            return False
        self.ip_ranges[provider] = nets
        self.network_regions[provider] = regions
        return True

    def _read_the_snapshot(
        self, read_of: SyncCloudIpStoreProtocol, providers: Collection[str]
    ) -> None:
        """Adopt what the store holds for every provider, whatever one of them
        does, then raise the first failure; the result of a read of a store that
        has been replaced meanwhile is dropped."""
        store = self._store_of_the_app_in_force(read_of)
        failure: Exception | None = None
        for provider in _bare_provider_names(providers):
            try:
                cached = store.get(provider)
                if not self._adopt_if_the_store_read_is_in_force(
                    read_of, provider, cached
                ):
                    return
            except Exception as e:
                self._reraise_missing_downloader(e)
                if not self._keep_the_provider_known_if_the_store_read_is_in_force(
                    read_of, provider
                ):
                    return
                failure = failure if failure is not None else e
        if failure is not None:
            raise failure
