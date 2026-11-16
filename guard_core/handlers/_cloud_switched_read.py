import asyncio
import logging
import time
from collections.abc import Collection
from typing import TYPE_CHECKING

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
        asyncio.AbstractEventLoop, tuple[asyncio.Task[None], object, float]
    ]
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
        if self._switched_store_read_is_backing_off():
            return
        loop = asyncio.get_running_loop()
        for closed in [known for known in self._switch_reads if known.is_closed()]:
            del self._switch_reads[closed]
        read = self._switch_reads.get(loop)
        if read is None or read[0].done() or read[1] is not self._store:
            read = self._switch_reads[loop] = (
                asyncio.create_task(self._read_the_switched_store(providers)),
                self._store,
                time.monotonic(),
            )
        left = self._SWITCH_READ_BOUND_SECONDS - (time.monotonic() - read[2])
        if left <= 0:
            return
        try:
            await asyncio.wait_for(asyncio.shield(read[0]), timeout=left)
        except asyncio.TimeoutError:
            return

    def _switched_store_read_is_backing_off(self) -> bool:
        return (
            self._switch_retry_store is self._store
            and time.monotonic() < self._switch_retry_at
        )

    async def _read_the_switched_store(self, providers: Collection[str]) -> None:
        store = self._store
        try:
            if store is not None:
                await self._refresh_from_store_or_providers(
                    providers, 0, read_only=True
                )
        except Exception as e:
            if self._store is store:
                self._note_switched_read_failure(store, e)
            return
        if self._store is store:
            self.store_switched = False
            self._note_switched_read_recovered()

    def _note_switched_read_failure(self, store: object, error: Exception) -> None:
        """A failed read of a switched store is retried on the cadence of a failed
        range fetch; the outage is logged once, and the recovery once."""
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
                if self._store is not read_of:
                    return
                self._adopt_cached_ranges(provider, cached)
            except Exception as e:
                self._reraise_missing_downloader(e)
                if self._store is not read_of:
                    return
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                failure = failure or e
        if failure is not None:
            raise failure
