import asyncio
import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Collection
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from guard_core._utils.app_managers import AppManagers
from guard_core._utils.app_scope import ScopedAgentHandler, ScopedRedisHandler
from guard_core._utils.config_registry import ConfigHandlerRegistry
from guard_core._utils.logging_utils import _sanitize_for_log
from guard_core._utils.sampling import PerApp, observe_sampled_key
from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers._background_stop import (
    stop_before_redis_closes,
    stop_task_on_its_own_loop,
)
from guard_core.handlers._cloud_azure_fetch import (
    _AZURE_DOWNLOAD_ATTEMPT_TIMEOUT_SECONDS,
    _AZURE_DOWNLOAD_MAX_ATTEMPTS,
    _AZURE_DOWNLOAD_MAX_ELAPSED_SECONDS,
    _AZURE_DOWNLOAD_RETRY_DELAY_SECONDS,
    _AZURE_PAGE_FETCH_TIMEOUT_SECONDS,
    _AZURE_SERVICE_TAGS_DATE_PATTERN,
    _AZURE_SERVICE_TAGS_STALE_WARNING_DAYS,
    _AZURE_SERVICE_TAGS_URL_PATTERN,
    _AZURE_TRUSTED_DOWNLOAD_HOST,
    _download_azure_service_tags,
    _extract_azure_download_url,
    _extract_failover_link_url,
    _extract_generic_json_url,
    _extract_newest_service_tags_url,
    _is_trusted_azure_download_url,
    _parse_service_tags_date,
    _service_tags_sort_key,
    _warn_if_service_tags_url_is_stale,
    fetch_azure_ip_ranges,
)
from guard_core.handlers._cloud_provider_fetchers import (
    fetch_aws_ip_ranges,
    fetch_digitalocean_ip_ranges,
    fetch_gcp_ip_ranges,
    fetch_linode_ip_ranges,
    fetch_vultr_ip_ranges,
)
from guard_core.handlers._cloud_provider_registry import (
    _ALL_PROVIDERS,
    _bare_provider_names,
    _decode_cached,
    _encode_cached,
    _first_undecodable_entry,
    _parse_cloud_selectors,
)
from guard_core.handlers._cloud_range_index import NetworkIndex
from guard_core.handlers._cloud_range_urls import RANGE_URL_BY_PROVIDER
from guard_core.handlers._downloader import require_downloader_installed
from guard_core.handlers._retry_cadence import (
    describe_retry_cadence,
    retry_delay_seconds,
)
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.protocols.agent_protocol import AgentHandlerProtocol
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol
from guard_core.protocols.redis_protocol import RedisHandlerProtocol

__all__ = [
    "_ALL_PROVIDERS",
    "_AZURE_DOWNLOAD_ATTEMPT_TIMEOUT_SECONDS",
    "_AZURE_DOWNLOAD_MAX_ATTEMPTS",
    "_AZURE_DOWNLOAD_MAX_ELAPSED_SECONDS",
    "_AZURE_DOWNLOAD_RETRY_DELAY_SECONDS",
    "_AZURE_PAGE_FETCH_TIMEOUT_SECONDS",
    "_AZURE_SERVICE_TAGS_DATE_PATTERN",
    "_AZURE_SERVICE_TAGS_STALE_WARNING_DAYS",
    "_AZURE_SERVICE_TAGS_URL_PATTERN",
    "_AZURE_TRUSTED_DOWNLOAD_HOST",
    "CloudManager",
    "_bare_provider_names",
    "_decode_cached",
    "_download_azure_service_tags",
    "_encode_cached",
    "_extract_azure_download_url",
    "_extract_failover_link_url",
    "_extract_generic_json_url",
    "_extract_newest_service_tags_url",
    "_is_trusted_azure_download_url",
    "_parse_cloud_selectors",
    "_parse_service_tags_date",
    "_service_tags_sort_key",
    "_warn_if_service_tags_url_is_stale",
    "cloud_handler",
    "cloud_handler_for",
    "fetch_aws_ip_ranges",
    "fetch_azure_ip_ranges",
    "fetch_digitalocean_ip_ranges",
    "fetch_gcp_ip_ranges",
    "fetch_linode_ip_ranges",
    "fetch_vultr_ip_ranges",
    "rebind_cloud_handler",
]

logger = logging.getLogger("guard_core.handlers.cloud")


if TYPE_CHECKING:
    from guard_core.models import SecurityConfig


_FetchedRanges = (
    tuple[set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]]
    | set[ipaddress.IPv4Network | ipaddress.IPv6Network]
)


async def _fetch_provider_ranges(
    provider: str,
) -> tuple[set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]]:
    require_downloader_installed("cloud", "Fetching cloud provider ranges")
    fetchers: dict[str, Callable[[], Awaitable[_FetchedRanges]]] = {
        "AWS": fetch_aws_ip_ranges,
        "GCP": fetch_gcp_ip_ranges,
        "Azure": fetch_azure_ip_ranges,
        "DigitalOcean": fetch_digitalocean_ip_ranges,
        "Linode": fetch_linode_ip_ranges,
        "Vultr": fetch_vultr_ip_ranges,
    }
    result = await fetchers[provider]()
    if isinstance(result, tuple):
        return result
    return result, {}


_CLOUD_HANDLER_NAME = "cloud"


class _GraceClock:
    """When one app first needed a provider's ranges."""

    def __init__(self) -> None:
        self.first_needed_at: float | None = None

    def clear(self) -> None:
        self.first_needed_at = None


# Per app, not per manager: the module-level manager serves every app on a shared
# prefix, so a manager-wide clock would give an app started later no grace at all.
_GRACE_CLOCKS: PerApp[_GraceClock] = PerApp("cloud_grace", _GraceClock)


class CloudManager:
    _instance = None
    ip_ranges: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]]
    network_regions: dict[str, dict[str, str]]
    redis_handler = ScopedRedisHandler()
    agent_handler = ScopedAgentHandler()
    logger: logging.Logger
    last_updated: dict[str, datetime | None]
    _store: CloudIpStoreProtocol | None
    _redis_store_is_the_engines: bool = False
    _store_before_first_app: "tuple[CloudIpStoreProtocol | None, bool] | None" = None
    _refresh_task: asyncio.Task[None] | None
    _refresh_in_flight: bool
    _refresh_lock: asyncio.Lock
    _range_donor: "CloudManager | None"
    _empty_ranges_warned_at: dict[str, float]
    _range_indexes: dict[str, NetworkIndex]
    _corrupt_cache_warned_at: "OrderedDict[str, float]"
    _corrupt_cache_lock: threading.Lock
    _EMPTY_RANGES_WARNING_COOLDOWN = 300.0
    _FIRST_FETCH_GRACE_SECONDS = 30.0
    store_switched: bool = False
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
    _range_failures: int = 0
    _range_retry_at: float | None = None
    _CORRUPT_CACHE_WARNING_WINDOW = 60
    _MAX_TRACKED_CORRUPT_CACHE_PROVIDERS = 64
    _CORRUPT_ENTRY_LOG_LIMIT = 64

    def __new__(cls: type["CloudManager"]) -> "CloudManager":
        if cls._instance is None:
            cls._instance = cls._fresh()
        return cls._instance

    @classmethod
    def _fresh(cls: type["CloudManager"]) -> "CloudManager":
        instance = super().__new__(cls)
        instance.ip_ranges = {
            "AWS": set(),
            "GCP": set(),
            "Azure": set(),
            "DigitalOcean": set(),
            "Linode": set(),
            "Vultr": set(),
        }
        instance.network_regions = {provider: {} for provider in _ALL_PROVIDERS}
        instance.last_updated = {provider: None for provider in _ALL_PROVIDERS}
        instance.redis_handler = None
        instance.agent_handler = None
        instance.logger = logging.getLogger("guard_core.handlers.cloud")
        instance._store = InMemoryCloudIpStore()
        instance._redis_store_is_the_engines = False
        instance._store_before_first_app = None
        instance._refresh_task = None
        instance._refresh_in_flight = False
        instance._refresh_lock = asyncio.Lock()
        instance._empty_ranges_warned_at = {}
        instance._range_failures = 0
        instance._range_retry_at = None
        instance._corrupt_cache_warned_at = OrderedDict()
        instance._corrupt_cache_lock = threading.Lock()
        instance._range_indexes = {}
        instance._range_donor = None
        instance.store_switched = False
        instance._switch_reads = {}
        return instance

    @classmethod
    def _for_app(
        cls: type["CloudManager"], donor: "CloudManager", own_ranges: bool = False
    ) -> "CloudManager":
        """A manager with its own store, Redis handler and agent, over the
        provider ranges of ``donor``. The ranges, their regions, indexes and
        timestamps are the same objects: they come from the providers, not from
        a prefix, so N apps download and index them once. An app with a store of
        its own (``own_ranges``) starts from copies, so what its store holds
        never reaches another app."""
        instance = cls._fresh()
        if own_ranges:
            instance.ip_ranges = {name: set(r) for name, r in donor.ip_ranges.items()}
            instance.network_regions = {
                name: dict(r) for name, r in donor.network_regions.items()
            }
            instance.last_updated = dict(donor.last_updated)
            return instance
        instance.ip_ranges = donor.ip_ranges
        instance.network_regions = donor.network_regions
        instance.last_updated = donor.last_updated
        instance._range_indexes = donor._range_indexes
        instance._range_donor = donor
        return instance

    def _ranges_downloaded_within(
        self, provider: str, ttl: int
    ) -> (
        tuple[set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]] | None
    ):
        if self._range_donor is None:
            return None
        stamp = self.last_updated.get(provider)
        ranges = self.ip_ranges.get(provider)
        if stamp is None or not ranges:
            return None
        if (datetime.now(timezone.utc) - stamp).total_seconds() >= ttl:
            return None
        return ranges, self.network_regions.get(provider, {})

    def _warn_unusable_cache(self, provider: str, entries: set[str]) -> None:
        bad_entry = _first_undecodable_entry(entries)
        if observe_sampled_key(
            self._corrupt_cache_warned_at,
            self._corrupt_cache_lock,
            provider,
            window=self._CORRUPT_CACHE_WARNING_WINDOW,
            max_tracked=self._MAX_TRACKED_CORRUPT_CACHE_PROVIDERS,
        ):
            shown = _sanitize_for_log(
                (bad_entry or "")[: self._CORRUPT_ENTRY_LOG_LIMIT]
            )
            problem = (
                "empty" if bad_entry is None else f"undecodable (element '{shown}')"
            )
            self.logger.warning(
                "Cached cloud IP ranges for %s are %s; fetching them again.",
                provider,
                problem,
            )

    def _index_of(self, provider: str) -> NetworkIndex:
        networks = self.ip_ranges[provider]
        index = self._range_indexes.get(provider)
        if index is None or not index.describes(networks):
            index = NetworkIndex(networks)
            self._range_indexes[provider] = index
        return index

    def set_store(self, store: CloudIpStoreProtocol) -> None:
        self._store = store
        self._redis_store_is_the_engines = False

    def switch_store_of_the_serving_app(
        self, store: CloudIpStoreProtocol, is_the_engines_redis_store: bool = False
    ) -> None:
        """Serve from a store assigned after the app started. A fetch that failed
        against the old store must not hold requests on fail_secure for its retry
        delay: the retry is due now and the next request that needs ranges reads
        the new store."""
        self.set_store(store)
        self._redis_store_is_the_engines = is_the_engines_redis_store
        self.store_switched = True
        self._range_failures = max(self._range_failures, 1)
        self._range_retry_at = time.monotonic()

    async def adopt_the_switched_store(self, providers: Collection[str]) -> None:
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

    def remember_state_before_the_first_app(self) -> None:
        self._store_before_first_app = (
            self._store,
            self._redis_store_is_the_engines,
        )

    def forget_state_of_the_gone_app(self) -> None:
        """The store a gone app left on a default manager: the engine's Redis store
        holds that app's Redis handler, and a custom store was that app's choice."""
        before = self._store_before_first_app
        if before is not None:
            self._store, self._redis_store_is_the_engines = before

    def _store_of_the_app_in_force(
        self, store: CloudIpStoreProtocol
    ) -> CloudIpStoreProtocol:
        """The engine's Redis store is rebuilt over the handler of the app in force,
        so an app sharing this manager never reads or writes through the handler of
        another app, which may be closed."""
        handler = self.redis_handler
        if self._redis_store_is_the_engines and handler is not None:
            from guard_core.handlers.cloud_ip_stores import RedisCloudIpStore

            return RedisCloudIpStore(handler)
        return store

    async def schedule_refresh(
        self,
        providers: set[str] = _ALL_PROVIDERS,
        ttl: int = 3600,
        refresh: Callable[[], Awaitable[None]] | None = None,
    ) -> bool:
        """Refresh cloud IP ranges in the background without blocking the caller.

        Cloud-provider range fetches are multi-second network calls; running them
        inline on the request path blocks request handling for every caller. This
        fires the refresh as a single-flight background task instead: while one is in
        flight, further calls are no-ops. The gate is lock-guarded so concurrent
        callers (multi-threaded sync deployments) can't start duplicate refreshes.
        Passing ``refresh`` runs that callable as the background refresh instead of
        this manager's own ``refresh_async``, middleware callers use it to keep
        adapter overrides of ``refresh_cloud_ip_ranges`` on the periodic path.
        Returns True if a task was started.
        """

        async def _run_refresh() -> None:
            try:
                if refresh is None:
                    await self.refresh_async(providers, ttl=ttl)
                else:
                    await refresh()
            except Exception:
                self.logger.exception("Background cloud IP refresh failed")
            finally:
                self._refresh_in_flight = False

        async with self._refresh_lock:
            if self._refresh_in_flight:
                return False
            self._refresh_in_flight = True
            stop_before_redis_closes(self.redis_handler, self._stop_refresh_task)
            try:
                self._refresh_task = asyncio.create_task(_run_refresh())
            except RuntimeError:
                self.logger.exception("Could not schedule cloud IP refresh")
                self._refresh_in_flight = False
                return False
            return True

    async def _stop_refresh_task(self) -> None:
        await stop_task_on_its_own_loop(self._refresh_task)

    def _log_range_changes(
        self,
        provider: str,
        old_ranges: set[ipaddress.IPv4Network | ipaddress.IPv6Network],
        new_ranges: set[ipaddress.IPv4Network | ipaddress.IPv6Network],
    ) -> None:
        if old_ranges == new_ranges:
            return
        added = new_ranges - old_ranges
        removed = old_ranges - new_ranges
        self.logger.info(
            f"Cloud IP range update for {provider}: "
            f"+{len(added)} added, -{len(removed)} removed"
        )

    @staticmethod
    def _reraise_missing_downloader(error: Exception) -> None:
        if isinstance(error, DownloaderNotInstalledError):
            raise error

    async def _refresh_providers(
        self, providers: Collection[str] = _ALL_PROVIDERS
    ) -> None:
        for provider in _bare_provider_names(providers):
            try:
                ranges, regions = await _fetch_provider_ranges(provider)
                if ranges:
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                self._reraise_missing_downloader(e)
                self.logger.error(f"Failed to fetch {provider} IP ranges: {str(e)}")
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                    self.network_regions[provider] = {}

    async def initialize_redis(
        self,
        redis_handler: RedisHandlerProtocol,
        providers: Collection[str] = _ALL_PROVIDERS,
        ttl: int = 3600,
    ) -> None:
        self.redis_handler = redis_handler
        if isinstance(self._store, InMemoryCloudIpStore):
            from guard_core.handlers.cloud_ip_stores import RedisCloudIpStore

            self._store = RedisCloudIpStore(redis_handler)
            self._redis_store_is_the_engines = True
        await self.refresh_async(providers, ttl=ttl)

    async def initialize_agent(self, agent_handler: AgentHandlerProtocol) -> None:
        self.agent_handler = agent_handler

    async def refresh(self, providers: Collection[str] = _ALL_PROVIDERS) -> None:
        if self.redis_handler is not None:
            raise RuntimeError("Use refresh_async() when Redis is enabled")
        if isinstance(self._store, InMemoryCloudIpStore):
            try:
                await self._refresh_providers(providers)
            finally:
                self._note_range_attempt(providers)
            return
        await self.refresh_async(providers)

    def _note_range_attempt(self, providers: Collection[str]) -> None:
        """Record how an attempt ended: a provider still without ranges starts or
        lengthens the retry delay, and a full load ends the outage."""
        missing = [
            p for p in _bare_provider_names(providers) if not self.ip_ranges.get(p)
        ]
        if not missing:
            self._range_failures = 0
            self._range_retry_at = None
            return
        self._range_failures += 1
        self._range_retry_at = time.monotonic() + retry_delay_seconds(
            self._range_failures
        )

    def ranges_retry_due(self, providers: Collection[str]) -> bool:
        """True when a failed attempt left a blocked provider without ranges and
        the retry delay is over. The caller starts a refresh, so an outage of the
        range source ends by itself, without a restart or a ``refresh()`` call.
        Costs one integer test per request while every attempt has succeeded."""
        retry_at = self._range_retry_at
        if not self._range_failures or retry_at is None:
            return False
        if time.monotonic() < retry_at:
            return False
        blocked, _carveouts = _parse_cloud_selectors(providers)
        return any(not self.ip_ranges.get(name) for name in blocked)

    def _adopt_cached_ranges(self, provider: str, cached: set[str] | None) -> bool:
        if cached is None:
            return False
        if not cached:
            self._warn_unusable_cache(provider, set())
            return False
        try:
            nets, regions = _decode_cached(cached)
        except ValueError:
            self._warn_unusable_cache(provider, cached)
            return False
        self.ip_ranges[provider] = nets
        self.network_regions[provider] = regions
        return True

    async def refresh_async(
        self, providers: Collection[str] = _ALL_PROVIDERS, ttl: int = 3600
    ) -> None:
        try:
            await self._refresh_from_store_or_providers(providers, ttl)
        finally:
            self._note_range_attempt(providers)

    async def _refresh_from_store_or_providers(
        self, providers: Collection[str], ttl: int, read_only: bool = False
    ) -> None:
        if self._store is None:
            await self._refresh_providers_via_redis_handler(providers, ttl=ttl)
            return

        if read_only:
            await self._read_the_snapshot(self._store, providers)
            return

        store = self._store_of_the_app_in_force(self._store)
        for provider in _bare_provider_names(providers):
            try:
                if self._adopt_cached_ranges(provider, await store.get(provider)):
                    continue

                downloaded = self._ranges_downloaded_within(provider, ttl)
                if downloaded is not None:
                    await store.set(provider, _encode_cached(*downloaded), ttl=ttl)
                    continue

                ranges, regions = await _fetch_provider_ranges(provider)
                if ranges:
                    await store.set(
                        provider,
                        _encode_cached(ranges, regions),
                        ttl=ttl,
                    )
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                self._reraise_missing_downloader(e)
                self.logger.error(f"Failed to refresh {provider} IP ranges: {str(e)}")
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()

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
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                failure = failure or e
        if failure is not None:
            raise failure

    async def _refresh_providers_via_redis_handler(
        self, providers: Collection[str], ttl: int = 3600
    ) -> None:
        if self.redis_handler is None:
            await self._refresh_providers(providers)
            return

        for provider in _bare_provider_names(providers):
            try:
                cached = await self.redis_handler.get_key("cloud_ranges_v2", provider)
                if cached:
                    entries = set(cached.split(","))
                    try:
                        nets, regions = _decode_cached(entries)
                    except ValueError:
                        self._warn_unusable_cache(provider, entries)
                    else:
                        self.ip_ranges[provider] = nets
                        self.network_regions[provider] = regions
                        continue
                elif cached is not None:
                    self._warn_unusable_cache(provider, set())

                ranges, regions = await _fetch_provider_ranges(provider)
                if ranges:
                    await self.redis_handler.set_key(
                        "cloud_ranges_v2",
                        provider,
                        ",".join(sorted(_encode_cached(ranges, regions))),
                        ttl=ttl,
                    )
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                self._reraise_missing_downloader(e)
                self.logger.error(f"Failed to refresh {provider} IP ranges: {str(e)}")
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()

    def _warn_empty_ranges(self, provider: str) -> None:
        now = time.monotonic()
        warned_at = self._empty_ranges_warned_at.get(provider)
        if (
            warned_at is not None
            and now - warned_at < self._EMPTY_RANGES_WARNING_COOLDOWN
        ):
            return
        self._empty_ranges_warned_at[provider] = now
        self.logger.warning(
            "Cloud IP ranges for %s are not populated yet; is_cloud_ip is "
            "returning not-blocked for every %s IP until the initial fetch "
            "completes.",
            provider,
            provider,
        )

    def providers_without_ranges(
        self, providers: Collection[str], config: "SecurityConfig | None" = None
    ) -> list[str]:
        """The blocked providers that still have no ranges once the first fetch has
        had ``_FIRST_FETCH_GRACE_SECONDS`` from the first request of the app (its
        ``config``) that needed them. The grace starts at that request, not at
        startup, because a fetch is only needed once a request asks for it and a
        lazy start begins it then.
        Inside the grace a request passes as before, so a boot-time fetch does not
        refuse every request; after it, the caller follows ``fail_secure``."""
        blocked, _carveouts = _parse_cloud_selectors(providers)
        empty = sorted(name for name in blocked if not self.ip_ranges.get(name))
        if not empty:
            return []
        now = time.monotonic()
        clock = _GRACE_CLOCKS.for_app(config)
        if clock.first_needed_at is None:
            clock.first_needed_at = now
        if now - clock.first_needed_at < self._FIRST_FETCH_GRACE_SECONDS:
            return []
        for name in empty:
            self._warn_ranges_still_unknown(name)
        return empty

    def _warn_ranges_still_unknown(self, provider: str) -> None:
        now = time.monotonic()
        warned_at = self._empty_ranges_warned_at.get(provider)
        if (
            warned_at is not None
            and now - warned_at < self._EMPTY_RANGES_WARNING_COOLDOWN
        ):
            return
        self._empty_ranges_warned_at[provider] = now
        url = RANGE_URL_BY_PROVIDER.get(provider, "its range URL")
        self.logger.warning(
            "Cloud IP ranges for %s are still not loaded %d s after the first "
            "request that needed them: the host could not reach %s, and "
            "cloud_ip_store holds no snapshot. Requests follow fail_secure until a "
            "fetch succeeds (denied when it is on, passed when it is off). "
            "Remedies: allow egress to that URL, set cloud_ip_store (Redis "
            "provides one automatically when it is enabled) so the ranges survive "
            "a restart, or set fail_secure=False. The fetch is %s. Logged once per "
            "%d s.",
            provider,
            int(self._FIRST_FETCH_GRACE_SECONDS),
            url,
            describe_retry_cadence(),
            int(self._EMPTY_RANGES_WARNING_COOLDOWN),
        )

    def is_cloud_ip(self, ip: str, providers: Collection[str] = _ALL_PROVIDERS) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip)
            blocked, carveouts = _parse_cloud_selectors(providers)
            for provider in blocked:
                if provider not in self.ip_ranges:
                    continue
                if not self.ip_ranges[provider]:
                    self._warn_empty_ranges(provider)
                allowed_regions = carveouts.get(provider)
                provider_regions = self.network_regions.get(provider, {})
                for network in self._index_of(provider).containing(ip_obj):
                    if allowed_regions and (
                        provider_regions.get(str(network)) in allowed_regions
                    ):
                        continue
                    return True
            return False
        except ValueError:
            self.logger.error(f"Invalid IP address: {ip}")
            return False

    def get_status(self) -> dict[str, dict[str, bool | datetime | int | None]]:
        return {
            provider: {
                "ready": bool(self.ip_ranges.get(provider)),
                "last_refreshed": self.last_updated.get(provider),
                "entries": len(self.ip_ranges.get(provider, set())),
            }
            for provider in _ALL_PROVIDERS
        }

    def get_cloud_provider_details(
        self, ip: str, providers: Collection[str] = _ALL_PROVIDERS
    ) -> tuple[str, str] | None:
        try:
            ip_obj = ipaddress.ip_address(ip)
            for provider in _bare_provider_names(providers):
                if provider in self.ip_ranges:
                    for network in self._index_of(provider).containing(ip_obj):
                        return (provider, str(network))
            return None
        except ValueError:
            self.logger.error(f"Invalid IP address: {ip}")
            return None

    async def send_cloud_detection_event(
        self,
        ip: str,
        provider: str,
        network: str,
        action_taken: str = "request_blocked",
        **attribution: object,
    ) -> None:
        from guard_core.core.events.event_types import EVENT_CLOUD_BLOCKED

        if not self.agent_handler:
            return

        await self._send_cloud_event(
            event_type=EVENT_CLOUD_BLOCKED,
            ip_address=ip,
            action_taken=action_taken,
            reason=f"IP belongs to blocked cloud provider: {provider}",
            cloud_provider=provider,
            network=network,
            rule_type="cloud_blacklist",
            **attribution,
        )

    async def _send_cloud_event(
        self,
        event_type: str,
        ip_address: str,
        action_taken: str,
        reason: str,
        **kwargs: object,
    ) -> None:
        if not self.agent_handler:
            return

        try:
            from guard_core._pydantic_plugin_mute import get_telemetry_model

            SecurityEvent = get_telemetry_model("SecurityEvent")

            event = SecurityEvent(
                timestamp=datetime.now(timezone.utc),
                event_type=event_type,
                ip_address=ip_address,
                action_taken=action_taken,
                reason=reason,
                rule_type=kwargs.get("rule_type"),
                handler_name=_CLOUD_HANDLER_NAME,
                metadata=kwargs,
            )
            await self.agent_handler.send_event(event)
        except Exception as e:
            self.logger.error(f"Failed to send cloud event to agent: {e}")


cloud_handler = CloudManager()

_APP_CLOUD_MANAGERS: AppManagers[CloudManager] = AppManagers(
    "cloud", distinguishing_field="cloud_ip_store"
)


class CloudMoves:
    """How many times the app of a config moved onto another cloud manager."""

    count = 0


_CLOUD_MOVES: ConfigHandlerRegistry[CloudMoves] = ConfigHandlerRegistry()


def cloud_moves_of(config: "SecurityConfig") -> CloudMoves:
    """Held by the checks that hold the app's manager, so a move of another app
    never makes them look again."""
    moves = _CLOUD_MOVES.lookup(config)
    if moves is None:
        moves = CloudMoves()
        _CLOUD_MOVES.register(config, moves)
    return moves


def _fresh_manager_for(config: "SecurityConfig") -> Callable[[], CloudManager]:
    own_ranges = config.cloud_ip_store is not None
    return lambda: CloudManager._for_app(cloud_handler, own_ranges)


def cloud_handler_for(config: "SecurityConfig", bind: bool = False) -> CloudManager:
    """The cloud manager of the app built from config.

    The module-level ``cloud_handler`` serves the first app and any app that
    shares its Redis prefix or has no Redis. An app on its own prefix gets a
    manager with its own Redis store and agent over the same provider ranges.
    ``bind`` (the app's handler set) decides; the rest look it up.
    """
    if bind:
        return _APP_CLOUD_MANAGERS.bind(
            config, cloud_handler, _fresh_manager_for(config)
        )
    return _APP_CLOUD_MANAGERS.find(config, cloud_handler)


def rebind_cloud_handler(
    config: "SecurityConfig",
    store: CloudIpStoreProtocol | None = None,
    is_the_engines_redis_store: bool = False,
) -> CloudManager:
    """Move the app of this config to the manager its ``cloud_ip_store`` now calls
    for, and serve ``store`` from it when one is given."""
    manager = _APP_CLOUD_MANAGERS.rebind(
        config, cloud_handler, _fresh_manager_for(config)
    )
    cloud_moves_of(config).count += 1
    if store is not None:
        manager.switch_store_of_the_serving_app(store, is_the_engines_redis_store)
    return manager
