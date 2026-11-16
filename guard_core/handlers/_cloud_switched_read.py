import asyncio
import logging
import threading
import time
from collections.abc import Collection
from typing import TYPE_CHECKING

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers._cloud_provider_registry import _bare_provider_names
from guard_core.handlers._retry_cadence import retry_delay_seconds
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol


class SwitchedReads:
    """The read of a store assigned while the app runs: one read in flight per
    event loop, a total wait bound, a retry cadence after a failure, and one log
    line per outage and per recovery. ``CloudManager`` is the only subclass."""

    _store: CloudIpStoreProtocol | None
    logger: logging.Logger
    ip_ranges: dict
    store_switched: bool
    _switch_reads: dict[
        asyncio.AbstractEventLoop,
        tuple[asyncio.Task[Exception | None], object, float],
    ]
    _switch_lock: threading.Lock
    _switch_failures: int = 0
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

        def _adopt_cached_ranges(
            self, provider: str, cached: set[str] | None
        ) -> bool: ...

        def _reraise_missing_downloader(self, error: Exception) -> None: ...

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
        with self._switch_lock:
            if self._switched_store_read_is_backing_off():
                return
            read = self._read_of_this_loop(providers)
        left = self._SWITCH_READ_BOUND_SECONDS - (time.monotonic() - read[2])
        if left <= 0:
            return
        done, _ = await asyncio.wait({read[0]}, timeout=left)
        raised = read[0].result() if done else None
        if raised is not None:
            raise raised

    def _read_of_this_loop(
        self, providers: Collection[str]
    ) -> tuple[asyncio.Task[Exception | None], object, float]:
        loop = asyncio.get_running_loop()
        for closed in [known for known in self._switch_reads if known.is_closed()]:
            del self._switch_reads[closed]
        read = self._switch_reads.get(loop)
        if read is None or read[0].done() or read[1] is not self._store:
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
        with self._switch_lock:
            return self._book_the_switched_read(store, error)

    def _book_the_switched_read(
        self, store: object, error: Exception | None
    ) -> Exception | None:
        """Book the outcome of a read of ``store``, nothing when it was replaced
        meanwhile. A store with no downloader is no outage: its error is returned
        for the requests waiting on the read to raise, as on the regular path."""
        if self._store is not store:
            return None
        if error is None:
            self.store_switched = False
            self._note_switched_read_recovered()
        elif isinstance(error, DownloaderNotInstalledError):
            return error
        else:
            self._note_switched_read_failure(store, error)
        return None

    def _note_switched_read_failure(self, store: object, error: Exception) -> None:
        """A failed read of a switched store is retried on the cadence of a failed
        range fetch; the outage is logged once, and the recovery once. A failure of
        the same store inside its open retry window is the same outage: it is not
        counted again."""
        if (
            self._switch_retry_store is store
            and time.monotonic() < self._switch_retry_at
        ):
            return
        if self._switch_retry_store is not store:
            self._switch_failures = 0
        if not self._switch_failures:
            self.logger.error(f"Failed to read the switched cloud IP store: {error}")
        self._switch_failures += 1
        self._switch_retry_store = store
        self._switch_retry_at = time.monotonic() + retry_delay_seconds(
            self._switch_failures
        )

    def _note_switched_read_recovered(self) -> None:
        if self._switch_failures:
            self.logger.info(
                "The switched cloud IP store was read again after "
                f"{self._switch_failures} failed attempts"
            )
        self._switch_failures = 0
        self._switch_retry_at = 0.0

    def _adopt_if_the_store_read_is_in_force(
        self, read_of: CloudIpStoreProtocol, provider: str, cached: set[str] | None
    ) -> bool:
        with self._switch_lock:
            if self._store is not read_of:
                return False
            self._adopt_cached_ranges(provider, cached)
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
                if self._store is not read_of:
                    return
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                failure = failure or e
        if failure is not None:
            raise failure
