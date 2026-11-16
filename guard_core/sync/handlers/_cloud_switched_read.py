import logging
import threading
import time
from collections.abc import Collection
from typing import TYPE_CHECKING

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.sync.handlers._cloud_provider_registry import _bare_provider_names
from guard_core.sync.handlers._retry_cadence import retry_delay_seconds
from guard_core.sync.protocols.cloud_ip_store_protocol import SyncCloudIpStoreProtocol


class SwitchedReads:
    """The read of a store assigned while the app runs: one read in flight per
    event loop, a total wait bound, a retry cadence after a failure, and one log
    line per outage and per recovery. ``CloudManager`` is the only subclass."""

    _store: SyncCloudIpStoreProtocol | None
    logger: logging.Logger
    ip_ranges: dict
    store_switched: bool
    _switch_read: tuple[threading.Event, object, float, list[Exception]] | None = None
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
            self, store: SyncCloudIpStoreProtocol
        ) -> SyncCloudIpStoreProtocol: ...

        def _adopt_cached_ranges(
            self, provider: str, cached: set[str] | None
        ) -> bool: ...

        def _reraise_missing_downloader(self, error: Exception) -> None: ...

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
        if read[3]:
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
            with self._switch_lock:
                raised = self._book_the_switched_read(store, error)
            if raised is not None:
                missing_downloader.append(raised)
        finally:
            finished.set()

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
        self, read_of: SyncCloudIpStoreProtocol, provider: str, cached: set[str] | None
    ) -> bool:
        with self._switch_lock:
            if self._store is not read_of:
                return False
            self._adopt_cached_ranges(provider, cached)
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
                if self._store is not read_of:
                    return
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                failure = failure or e
        if failure is not None:
            raise failure
