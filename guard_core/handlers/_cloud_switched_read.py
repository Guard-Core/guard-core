import asyncio
import contextlib
import logging
import os
import threading
import time
import weakref
from collections.abc import Callable, Collection
from functools import partial
from typing import TYPE_CHECKING

from guard_core._utils.sensitive_names import redacted_exception_text
from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers._background_log_write import (
    reporting_a_failed_log_write,
)
from guard_core.handlers._cloud_provider_registry import (
    _bare_provider_names,
    _decode_cached,
)
from guard_core.handlers._outage_ids import next_outage_id
from guard_core.handlers._retry_cadence import retry_delay_seconds
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol

# A forked child has none of the parent's threads: a lock one of them held stays
# held for good. Every manager gets a new lock and forgets its reads and outages.
# A reload of this module runs it again in the same namespace: the set of managers
# and the hook stay single.
_SWITCH_MANAGERS: weakref.WeakSet["SwitchedReads"] = globals().get(
    "_SWITCH_MANAGERS", weakref.WeakSet()
)


def _forget_the_switch_state_of_the_parent() -> None:
    for manager in tuple(_SWITCH_MANAGERS):
        manager._forget_the_switch_state_of_the_parent()


if not globals().get("_FORK_HOOK_REGISTERED"):
    with contextlib.suppress(AttributeError):
        os.register_at_fork(after_in_child=_forget_the_switch_state_of_the_parent)
    _FORK_HOOK_REGISTERED = True


def _outage_of(store: object, outage_id: str | None) -> str:
    """The outage and store a line names: the closing line carries the id of the
    opening line."""
    return f"outage {outage_id}, store {type(store).__name__}"


class _RetryStash:
    """The retry state of stores that are no longer in force, each held by a weak
    reference to its store: a store put back finds its state again, a store nobody
    holds any more releases it. A store that cannot be weakly referenced keeps
    none, except the one replaced last, which is held strongly until the next
    replacement."""

    def __init__(self) -> None:
        self._entries: dict[
            int, tuple[weakref.ref[object], int, float, str | None]
        ] = {}
        self._last_unweakable: tuple[object, int, float, str | None] | None = None

    def keep(
        self, store: object, failures: int, retry_at: float, outage_id: str | None
    ) -> object:
        """Called at every replacement: the store replaced now is the only one
        held strongly, and only when it cannot be weakly referenced. The strong
        reference this call lets go of is returned, so the caller releases it
        after its lock: the store's ``__del__`` runs there, not under the lock."""
        dropped = self._last_unweakable
        self._last_unweakable = None
        if store is None or not failures:
            return dropped
        key = id(store)
        try:
            ref = weakref.ref(store, partial(self._forget, key))
        except TypeError:
            self._last_unweakable = (store, failures, retry_at, outage_id)
            return dropped
        self._entries[key] = (ref, failures, retry_at, outage_id)
        return dropped

    def take(self, store: object) -> tuple[int, float, str | None] | None:
        last = self._last_unweakable
        if last is not None and last[0] is store:
            self._last_unweakable = None
            return last[1], last[2], last[3]
        entry = self._entries.pop(id(store), None)
        if entry is None or entry[0]() is not store:
            return None
        return entry[1], entry[2], entry[3]

    def _forget(self, key: int, ref: weakref.ref[object]) -> None:
        entry = self._entries.get(key)
        if entry is not None and entry[0] is ref:
            self._entries.pop(key, None)


class SwitchedReads:
    """The read of a store assigned while the app runs: one read in flight per
    event loop, a total wait bound, a retry cadence after a failure, and one log
    line per outage and per recovery. ``CloudManager`` is the only subclass."""

    _store: CloudIpStoreProtocol | None
    _redis_store_is_the_engines: bool
    logger: logging.Logger
    ip_ranges: dict
    network_regions: dict
    store_switched: bool
    _switch_reads: dict[
        asyncio.AbstractEventLoop,
        tuple[asyncio.Task[Exception | None], object, float],
    ]
    _switch_lock: threading.Lock
    _switch_failures: int = 0
    _switch_outage_id: str | None = None
    _switch_retry_at: float = 0.0
    _switch_retry_store: object = None
    # How long, counted from the start of the read of a switched store, requests
    # wait for it. One read is one get per blocked provider (six at most), so a
    # healthy store answers well inside this; once a read is older than this,
    # requests no longer wait and are judged on the ranges the app serves.
    _SWITCH_READ_BOUND_SECONDS = 5.0

    if TYPE_CHECKING:

        def _store_of_the_app_in_force(
            self, store: CloudIpStoreProtocol
        ) -> CloudIpStoreProtocol: ...

        def _reraise_missing_downloader(self, error: Exception) -> None: ...

        def _warn_unusable_cache(self, provider: str, entries: set[str]) -> None: ...

        async def _refresh_from_store_or_providers(
            self, providers: Collection[str], ttl: int, read_only: bool = False
        ) -> None: ...

    async def adopt_switched_store_read(self, providers: Collection[str]) -> None:
        """Read the snapshot of a store assigned while the app runs, for the
        requests that need ranges, whatever the old store had loaded. One read
        runs as its own task that every concurrent request awaits, so none of
        them is judged on the old ranges while it is in flight and a cancelled
        waiter never cancels it for the others. The flag is cleared only by a
        read that succeeded. Past the bound a request is judged on the ranges the
        app already serves, or on fail_secure when it has none, and the next
        request retries. The fetch, when the snapshot is missing, stays with the
        regular refresh."""
        released: list[object] = []
        with self._switch_lock:
            if self._switched_store_read_is_backing_off():
                return
            read = self._read_of_this_loop(providers, released)
        released.clear()
        left = self._SWITCH_READ_BOUND_SECONDS - (time.monotonic() - read[2])
        if left <= 0:
            return
        done, _ = await asyncio.wait({read[0]}, timeout=left)
        raised = read[0].result() if done else None
        if raised is not None and self._store is read[1]:
            raise raised

    def _read_of_this_loop(
        self, providers: Collection[str], released: list[object]
    ) -> tuple[asyncio.Task[Exception | None], object, float]:
        loop = asyncio.get_running_loop()
        for closed in [known for known in self._switch_reads if known.is_closed()]:
            released.append(self._switch_reads.pop(closed))
        read = self._switch_reads.get(loop)
        if read is None or read[0].done() or read[1] is not self._store:
            released.append(read)
            task = asyncio.create_task(self._read_the_switched_store(providers))
            read = self._switch_reads[loop] = (task, self._store, time.monotonic())
        return read

    def _switched_store_read_is_backing_off(self) -> bool:
        return (
            self._switch_retry_store is self._store
            and time.monotonic() < self._switch_retry_at
        )

    async def _read_the_switched_store(
        self, providers: Collection[str]
    ) -> Exception | None:
        """The missing downloader of the store in force is the task's result, not
        its exception: a read nobody waits for any more leaves nothing for asyncio
        to report as unretrieved."""
        store = self._store
        error: Exception | None = None
        try:
            if store is not None:
                await self._refresh_from_store_or_providers(
                    providers, 0, read_only=True
                )
        except Exception as e:
            error = e
        return self._book_the_switched_read(store, error)

    def _book_the_switched_read(
        self, store: object, error: Exception | None
    ) -> Exception | None:
        """Book the outcome of a read of ``store`` under the lock, nothing when it
        was replaced meanwhile. A store with no downloader is no outage: its error
        is returned for the requests waiting on the read to raise, as on the
        regular path. Under the lock nothing calls out and nothing drops a
        reference (``released`` holds what the booking replaces until the lock is
        gone). The line is written right after the lock is released, by the thread
        that booked it, as every other line of the engine is; the closing line
        carries the id of the opening line (``_outage_of``), which pairs them
        whatever thread writes each."""
        line: Callable[[], None] | None = None
        with self._switch_lock:
            released = [self._switch_retry_store]
            if self._store is not store:
                return None
            if isinstance(error, DownloaderNotInstalledError):
                return error
            if error is None:
                self.store_switched = False
                failed, outage_id = self._count_the_recovery(store)
                if failed:
                    line = partial(
                        self._note_switched_read_recovered,
                        failed,
                        _outage_of(store, outage_id),
                    )
            elif self._count_the_failure(store):
                line = partial(
                    self._note_switched_read_failure,
                    error,
                    _outage_of(store, self._switch_outage_id),
                )
        del released
        if line is not None:
            with reporting_a_failed_log_write():
                line()
        return None

    def _begin_the_switch_state(self) -> None:
        """A new lock and no reads: at construction and in a forked
        child, which has none of the parent's threads."""
        self._switch_lock = threading.Lock()
        self._forget_the_reads_of_the_parent()
        _SWITCH_MANAGERS.add(self)

    def _forget_the_switch_state_of_the_parent(self) -> None:
        self._begin_the_switch_state()
        self._switch_failures = 0
        self._switch_retry_at = 0.0
        self._switch_retry_store = None
        self._switch_outage_id = None
        self._switch_stash = None

    def _count_the_failure(self, store: object) -> bool:
        """Count a failed read of a switched store, retried on the cadence of a
        failed range fetch; True when it opens an outage. A failure of the same
        store inside its open retry window is the same outage: not counted again.
        A store books an ERROR only on its first failure and an INFO only on the read
        that follows the retry window (``retry_delay_seconds``, _retry_cadence.py,
        at least 45 s), so it books at most two lines per 45 s; the first failure
        draws the outage id the closing line carries."""
        if (
            self._switch_retry_store is store
            and time.monotonic() < self._switch_retry_at
        ):
            return False
        if self._switch_retry_store is not store:
            self._switch_failures = 0
        first = not self._switch_failures
        if first:
            self._switch_outage_id = next_outage_id()
        self._switch_failures += 1
        self._switch_retry_store = store
        self._switch_retry_at = time.monotonic() + retry_delay_seconds(
            self._switch_failures
        )
        return first

    def _count_the_recovery(self, store: object) -> tuple[int, str | None]:
        """The failed attempts and the outage id that belong to ``store``: a count
        kept for a store since replaced is no attempt of this one."""
        mine = self._switch_retry_store is store
        failed = self._switch_failures if mine else 0
        outage_id = self._switch_outage_id if mine else None
        self._switch_failures = 0
        self._switch_retry_at = 0.0
        self._switch_outage_id = None
        return failed, outage_id

    def _note_switched_read_failure(self, error: Exception | None, outage: str) -> None:
        self.logger.error(
            f"Failed to read the switched cloud IP store: "
            f"{redacted_exception_text(error)} ({outage})"
        )

    def _note_switched_read_recovered(self, failed_attempts: int, outage: str) -> None:
        self.logger.info(
            "The switched cloud IP store was read again after "
            f"{failed_attempts} failed attempts ({outage})"
        )

    def _put_the_store_in_force(
        self,
        store: CloudIpStoreProtocol | None,
        is_the_engines_redis_store: bool,
        switched: bool = False,
    ) -> None:
        """The one writer of the store in force: under the lock, so a booking or an
        adoption that checked the old store never lands on the new one. The
        replaced store stays in ``replaced`` and every other reference the section
        replaces goes into ``released``, which this frame holds until after the
        lock: a store's ``__del__`` never runs under it."""
        released: list[object] = []
        with self._switch_lock:
            replaced = self._store
            self._store = store
            self._redis_store_is_the_engines = is_the_engines_redis_store
            if switched:
                self.store_switched = True
            if replaced is not store:
                self._hand_the_retry_state_to(store, released)
            self._drop_the_reads_of_other_stores(store, released)

    _switch_stash: _RetryStash | None = None

    def _hand_the_retry_state_to(self, store: object, released: list[object]) -> None:
        """Each store keeps its own retry state: the one in force is held here, the
        state of a replaced store goes to a weak stash and comes back when that
        store is put again."""
        stash = self._switch_stash = self._switch_stash or _RetryStash()
        kept = stash.take(store)
        released.append(self._switch_retry_store)
        released.append(
            stash.keep(
                self._switch_retry_store,
                self._switch_failures,
                self._switch_retry_at,
                self._switch_outage_id,
            )
        )
        self._switch_retry_store = store if kept else None
        self._switch_failures, self._switch_retry_at, self._switch_outage_id = kept or (
            0,
            0.0,
            None,
        )

    def _drop_the_reads_of_other_stores(
        self, store: object, released: list[object]
    ) -> None:
        released.append(self._switch_reads)
        self._switch_reads = {
            loop: read for loop, read in self._switch_reads.items() if read[1] is store
        }

    def _forget_the_reads_of_the_parent(self) -> None:
        self._switch_reads = {}

    def _keep_the_provider_known_if_the_store_read_is_in_force(
        self, read_of: CloudIpStoreProtocol, provider: str
    ) -> bool:
        with self._switch_lock:
            if self._store is not read_of:
                return False
            if provider not in self.ip_ranges:
                self.ip_ranges[provider] = set()
            return True

    def _adopt_if_the_store_read_is_in_force(
        self, read_of: CloudIpStoreProtocol, provider: str, cached: set[str] | None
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

    async def _read_the_snapshot(
        self, read_of: CloudIpStoreProtocol, providers: Collection[str]
    ) -> None:
        """Adopt what the store holds for every provider, whatever one of them
        does, then raise the first failure; the result of a read of a store that
        has been replaced meanwhile is dropped."""
        store = self._store_of_the_app_in_force(read_of)
        failure: Exception | None = None
        for provider in _bare_provider_names(providers):
            try:
                cached = await store.get(provider)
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
