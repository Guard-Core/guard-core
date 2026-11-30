import ipaddress
import logging
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Collection
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.sync._utils.app_managers import AppManagers
from guard_core.sync._utils.app_scope import ScopedAgentHandler, ScopedRedisHandler
from guard_core.sync._utils.ip_extraction import _parsed_ip_or_none
from guard_core.sync._utils.log_privacy import log_ip
from guard_core.sync._utils.logging_utils import _sanitize_for_log
from guard_core.sync._utils.sampling import observe_sampled_key
from guard_core.sync._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.sync.handlers import _cloud_followers
from guard_core.sync.handlers._background_log_write import (
    reporting_a_failed_log_write,
)
from guard_core.sync.handlers._background_stop import (
    lazy_start_checkpoint,
    run_until_stopped,
    stop_before_redis_closes,
)
from guard_core.sync.handlers._cloud_azure_fetch import (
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
from guard_core.sync.handlers._cloud_grace import _GRACE_CLOCKS
from guard_core.sync.handlers._cloud_provider_fetchers import (
    fetch_aws_ip_ranges,
    fetch_digitalocean_ip_ranges,
    fetch_gcp_ip_ranges,
    fetch_linode_ip_ranges,
    fetch_vultr_ip_ranges,
)
from guard_core.sync.handlers._cloud_provider_registry import (
    _ALL_PROVIDERS,
    _bare_provider_names,
    _decode_cached,
    _encode_cached,
    _first_undecodable_entry,
    _parse_cloud_selectors,
    _parsed_cloud_selectors,
)
from guard_core.sync.handlers._cloud_range_index import NetworkIndex
from guard_core.sync.handlers._cloud_range_scan import CloudRangeScan
from guard_core.sync.handlers._cloud_range_urls import RANGE_URL_BY_PROVIDER
from guard_core.sync.handlers._cloud_switched_read import SwitchedReads
from guard_core.sync.handlers._downloader import require_downloader_installed
from guard_core.sync.handlers._retry_cadence import (
    describe_retry_cadence,
    retry_delay_seconds,
)
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.cloud_ip_store_protocol import SyncCloudIpStoreProtocol
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol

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
    "follow_the_cloud_manager_of",
    "rebind_cloud_handler",
]

logger = masking_tracebacks(logging.getLogger("guard_core.sync.handlers.cloud"))


if TYPE_CHECKING:
    from guard_core.models import SyncSecurityConfig


_FetchedRanges = (
    tuple[set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]]
    | set[ipaddress.IPv4Network | ipaddress.IPv6Network]
)


def _fetch_provider_ranges(
    provider: str,
) -> tuple[set[ipaddress.IPv4Network | ipaddress.IPv6Network], dict[str, str]]:
    require_downloader_installed("cloud", "Fetching cloud provider ranges")
    fetchers: dict[str, Callable[[], _FetchedRanges]] = {
        "AWS": fetch_aws_ip_ranges,
        "GCP": fetch_gcp_ip_ranges,
        "Azure": fetch_azure_ip_ranges,
        "DigitalOcean": fetch_digitalocean_ip_ranges,
        "Linode": fetch_linode_ip_ranges,
        "Vultr": fetch_vultr_ip_ranges,
    }
    result = fetchers[provider]()
    if isinstance(result, tuple):
        return result
    return result, {}


_CLOUD_HANDLER_NAME = "cloud"
# fixed text of the retry constants: built once, not by each warning
_RETRY_CADENCE = describe_retry_cadence()


class CloudManager(CloudRangeScan, SwitchedReads):
    _instance = None
    ip_ranges: dict[str, set[ipaddress.IPv4Network | ipaddress.IPv6Network]]
    network_regions: dict[str, dict[str, str]]
    redis_handler = ScopedRedisHandler()
    agent_handler = ScopedAgentHandler()
    logger: logging.Logger
    last_updated: dict[str, datetime | None]
    _store: SyncCloudIpStoreProtocol | None
    _redis_store_is_the_engines: bool = False
    _store_before_first_app: "tuple[SyncCloudIpStoreProtocol | None, bool] | None" = (
        None
    )
    _refresh_task: threading.Thread | None
    _refresh_stop: threading.Event
    _refresh_in_flight: bool
    _refresh_lock: threading.Lock
    _range_donor: "CloudManager | None"
    _empty_ranges_warned_at: dict[str, float]
    _range_indexes: dict[str, NetworkIndex]
    _corrupt_cache_warned_at: "OrderedDict[str, float]"
    _corrupt_cache_lock: threading.Lock
    _EMPTY_RANGES_WARNING_COOLDOWN = 300.0
    _FIRST_FETCH_GRACE_SECONDS = 30.0
    store_switched: bool = False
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
        instance.logger = masking_tracebacks(
            logging.getLogger("guard_core.sync.handlers.cloud")
        )
        instance._store = InMemoryCloudIpStore()
        instance._redis_store_is_the_engines = False
        instance._store_before_first_app = None
        instance._refresh_task = None
        instance._refresh_in_flight = False
        instance._refresh_stop = threading.Event()
        instance._refresh_lock = threading.Lock()
        instance._empty_ranges_warned_at = {}
        instance._range_failures = 0
        instance._range_retry_at = None
        instance._corrupt_cache_warned_at = OrderedDict()
        instance._corrupt_cache_lock = threading.Lock()
        instance._range_indexes = {}
        instance._range_donor = None
        instance.store_switched = False
        instance._begin_the_switch_state()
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

    def set_store(self, store: SyncCloudIpStoreProtocol) -> None:
        self._put_the_store_in_force(store, False)

    def switch_store_of_the_serving_app(
        self, store: SyncCloudIpStoreProtocol, is_the_engines_redis_store: bool = False
    ) -> None:
        """Serve from a store assigned after the app started. A fetch that failed
        against the old store must not hold requests on fail_secure for its retry
        delay: the retry is due now and the next request that needs ranges reads
        the new store."""
        self._put_the_store_in_force(store, is_the_engines_redis_store, switched=True)
        self._range_failures = max(self._range_failures, 1)
        self._range_retry_at = time.monotonic()

    def adopt_the_switched_store(self, providers: Collection[str]) -> None:
        """Read the snapshot of a store assigned while the app runs, for the
        requests that need ranges (see ``SwitchedReads``)."""
        self.adopt_switched_store_read(providers)

    def remember_state_before_the_first_app(self) -> None:
        self._store_before_first_app = (
            self._store,
            self._redis_store_is_the_engines,
        )

    def forget_state_of_the_gone_app(self) -> None:
        """The store a gone app left on a default manager: the engine's Redis store
        holds that app's Redis handler, and a custom store was that app's choice. Its
        warning tables go with it, so the next app logs its own cache warnings."""
        before = self._store_before_first_app
        if before is not None:
            self._put_the_store_in_force(*before)
        self._corrupt_cache_warned_at.clear()
        self._empty_ranges_warned_at.clear()

    def _store_of_the_app_in_force(
        self, store: SyncCloudIpStoreProtocol
    ) -> SyncCloudIpStoreProtocol:
        """The engine's Redis store is rebuilt over the handler of the app in force,
        so an app sharing this manager never reads or writes through the handler of
        another app, which may be closed."""
        handler = self.redis_handler
        if self._redis_store_is_the_engines and handler is not None:
            from guard_core.sync.handlers.cloud_ip_stores import RedisCloudIpStore

            return RedisCloudIpStore(handler)
        return store

    def schedule_refresh(
        self,
        providers: set[str] = _ALL_PROVIDERS,
        ttl: int = 3600,
        refresh: Callable[[], None] | None = None,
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

        def _run_refresh() -> None:
            run_until_stopped(self._refresh_stop, _refresh_once)

        def _refresh_once() -> None:
            try:
                if refresh is None:
                    self.refresh_async(providers, ttl=ttl)
                else:
                    refresh()
            except Exception:
                lazy_start_checkpoint()
                with reporting_a_failed_log_write():
                    self.logger.exception("Background cloud IP refresh failed")
            finally:
                self._refresh_in_flight = False

        with self._refresh_lock:
            if self._refresh_in_flight:
                return False
            self._refresh_in_flight = True
            self._refresh_stop = threading.Event()
            stop_before_redis_closes(self.redis_handler, self._stop_refresh_task)
            try:
                self._refresh_task = threading.Thread(target=_run_refresh, daemon=True)

                self._refresh_task.start()
            except RuntimeError:
                self.logger.exception("Could not schedule cloud IP refresh")
                self._refresh_in_flight = False
                return False
            return True

    def _stop_refresh_task(self) -> None:
        self._refresh_stop.set()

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

    def _refresh_providers(self, providers: Collection[str] = _ALL_PROVIDERS) -> None:
        for provider in _bare_provider_names(providers):
            try:
                ranges, regions = _fetch_provider_ranges(provider)
                if ranges:
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                self._reraise_missing_downloader(e)
                self.logger.error(
                    f"Failed to fetch {provider} IP ranges: "
                    f"{redacted_exception_text(e)}"
                )
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()
                    self.network_regions[provider] = {}

    def initialize_redis(
        self,
        redis_handler: SyncRedisHandlerProtocol,
        providers: Collection[str] = _ALL_PROVIDERS,
        ttl: int = 3600,
    ) -> None:
        self.redis_handler = redis_handler
        if isinstance(self._store, InMemoryCloudIpStore):
            from guard_core.sync.handlers.cloud_ip_stores import RedisCloudIpStore

            self._put_the_store_in_force(RedisCloudIpStore(redis_handler), True)
        self.refresh_async(providers, ttl=ttl)

    def initialize_agent(self, agent_handler: SyncAgentHandlerProtocol) -> None:
        self.agent_handler = agent_handler

    def refresh(self, providers: Collection[str] = _ALL_PROVIDERS) -> None:
        if self.redis_handler is not None:
            raise RuntimeError("Use refresh_async() when Redis is enabled")
        if isinstance(self._store, InMemoryCloudIpStore):
            try:
                self._refresh_providers(providers)
            finally:
                self._note_range_attempt(providers)
            return
        self.refresh_async(providers)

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
        adopted = self._adopt_cached_ranges_unlogged(provider, cached)
        if not adopted and cached is not None:
            self._warn_unusable_cache(provider, cached)
        return adopted

    def refresh_async(
        self, providers: Collection[str] = _ALL_PROVIDERS, ttl: int = 3600
    ) -> None:
        try:
            self._refresh_from_store_or_providers(providers, ttl)
        finally:
            self._note_range_attempt(providers)

    def _refresh_from_store_or_providers(
        self, providers: Collection[str], ttl: int, read_only: bool = False
    ) -> None:
        if self._store is None:
            self._refresh_providers_via_redis_handler(providers, ttl=ttl)
            return

        if read_only:
            self._read_the_snapshot(self._store, providers)
            return

        store = self._store_of_the_app_in_force(self._store)
        for provider in _bare_provider_names(providers):
            try:
                lazy_start_checkpoint()
                cached = store.get(provider)
                lazy_start_checkpoint()
                if self._adopt_cached_ranges(provider, cached):
                    continue

                downloaded = self._ranges_downloaded_within(provider, ttl)
                if downloaded is not None:
                    store.set(provider, _encode_cached(*downloaded), ttl=ttl)
                    continue

                ranges, regions = _fetch_provider_ranges(provider)
                lazy_start_checkpoint()
                if ranges:
                    store.set(
                        provider,
                        _encode_cached(ranges, regions),
                        ttl=ttl,
                    )
                    lazy_start_checkpoint()
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                lazy_start_checkpoint()
                self._reraise_missing_downloader(e)
                self.logger.error(
                    f"Failed to refresh {provider} IP ranges: "
                    f"{redacted_exception_text(e)}"
                )
                if provider not in self.ip_ranges:
                    self.ip_ranges[provider] = set()

    def _refresh_providers_via_redis_handler(
        self, providers: Collection[str], ttl: int = 3600
    ) -> None:
        if self.redis_handler is None:
            self._refresh_providers(providers)
            return

        for provider in _bare_provider_names(providers):
            try:
                lazy_start_checkpoint()
                cached = self.redis_handler.get_key("cloud_ranges_v2", provider)
                lazy_start_checkpoint()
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

                ranges, regions = _fetch_provider_ranges(provider)
                lazy_start_checkpoint()
                if ranges:
                    self.redis_handler.set_key(
                        "cloud_ranges_v2",
                        provider,
                        ",".join(sorted(_encode_cached(ranges, regions))),
                        ttl=ttl,
                    )
                    lazy_start_checkpoint()
                    old_ranges = self.ip_ranges.get(provider, set())
                    self._log_range_changes(provider, old_ranges, ranges)
                    self.ip_ranges[provider] = ranges
                    self.network_regions[provider] = regions
                    self.last_updated[provider] = datetime.now(timezone.utc)
            except Exception as e:
                lazy_start_checkpoint()
                self._reraise_missing_downloader(e)
                self.logger.error(
                    f"Failed to refresh {provider} IP ranges: "
                    f"{redacted_exception_text(e)}"
                )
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
        self, providers: Collection[str], config: "SyncSecurityConfig | None" = None
    ) -> list[str]:
        """The blocked providers that still have no ranges once the first fetch has
        had ``_FIRST_FETCH_GRACE_SECONDS`` from the first request of the app (its
        ``config``) that needed them. The grace starts at that request, not at
        startup, because a fetch is only needed once a request asks for it and a
        lazy start begins it then.
        Inside the grace a request passes as before, so a boot-time fetch does not
        refuse every request; after it, the caller follows ``fail_secure``."""
        blocked = _parsed_cloud_selectors(frozenset(providers))[0]
        if all(map(self.ip_ranges.get, blocked)):
            return []
        empty = [name for name in blocked if not self.ip_ranges.get(name)]
        return self._unknown_after_the_grace(empty, config) if empty else []

    def _unknown_after_the_grace(
        self, empty: list[str], config: "SyncSecurityConfig | None"
    ) -> list[str]:
        now = time.monotonic()
        clock = _GRACE_CLOCKS.for_app(config)
        if clock.first_needed_at is None:
            clock.first_needed_at = now
        if now - clock.first_needed_at < self._FIRST_FETCH_GRACE_SECONDS:
            return []
        # Sorted only here: inside the grace nothing is raised or warned in this order,
        # and a single name needs no sort call.
        if empty[1:]:
            empty.sort()
        for name in empty:
            self._warn_ranges_still_unknown(name, now)
        return empty

    def _warn_ranges_still_unknown(self, provider: str, now: float) -> None:
        # Its own cooldown key: is_cloud_ip's empty-ranges line may already have set the
        # provider's key in this window, and that must not silence this line.
        key = "still-unknown:" + provider
        warned_at = self._empty_ranges_warned_at.get(key)
        if (
            warned_at is not None
            and now - warned_at < self._EMPTY_RANGES_WARNING_COOLDOWN
        ):
            return
        self._empty_ranges_warned_at[key] = now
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
            _RETRY_CADENCE,
            int(self._EMPTY_RANGES_WARNING_COOLDOWN),
        )

    def is_cloud_ip(self, ip: str, providers: Collection[str] = _ALL_PROVIDERS) -> bool:
        """Whether the IP is in a range of a blocked provider. The IP is read
        through the engine's cached parse, then one pass searches the providers with
        ranges and warns of the ones without. The first-fetch grace is the check's
        own call of ``providers_without_ranges``, so this keeps v4.4.0's two
        arguments."""
        blocked, carved, carving = _parsed_cloud_selectors(frozenset(providers))
        ip_obj = _parsed_ip_or_none(ip)
        if ip_obj is None:
            self.logger.error(f"Invalid IP address: {log_ip(ip)}")
            return False
        return self._a_ranged_provider_holds(ip_obj, blocked, carved, carving)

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
            self.logger.error(f"Invalid IP address: {log_ip(ip)}")
            return None

    def send_cloud_detection_event(
        self,
        ip: str,
        provider: str,
        network: str,
        action_taken: str = "request_blocked",
        **attribution: object,
    ) -> None:
        from guard_core.sync.core.events.event_types import EVENT_CLOUD_BLOCKED

        if not self.agent_handler:
            return

        self._send_cloud_event(
            event_type=EVENT_CLOUD_BLOCKED,
            ip_address=ip,
            action_taken=action_taken,
            reason=f"IP belongs to blocked cloud provider: {provider}",
            cloud_provider=provider,
            network=network,
            rule_type="cloud_blacklist",
            **attribution,
        )

    def _send_cloud_event(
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
            self.agent_handler.send_event(event)
        except Exception as e:
            self.logger.error(
                f"Failed to send cloud event to agent: {redacted_exception_text(e)}"
            )


cloud_handler = CloudManager()

_APP_CLOUD_MANAGERS: AppManagers[CloudManager] = AppManagers(
    "cloud", distinguishing_field="cloud_ip_store"
)


def follow_the_cloud_manager_of(
    config: "SyncSecurityConfig", follower: _cloud_followers.CloudFollower
) -> None:
    """A check that holds the app's manager asks to be told when the app moves."""
    _cloud_followers.add_a_follower_of_the_cloud_manager(config, follower)


def _fresh_manager_for(config: "SyncSecurityConfig") -> Callable[[], CloudManager]:
    own_ranges = config.cloud_ip_store is not None
    return lambda: CloudManager._for_app(cloud_handler, own_ranges)


def cloud_handler_for(config: "SyncSecurityConfig", bind: bool = False) -> CloudManager:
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
    config: "SyncSecurityConfig",
    store: SyncCloudIpStoreProtocol | None = None,
    is_the_engines_redis_store: bool = False,
) -> CloudManager:
    """Move the app of this config to the manager its ``cloud_ip_store`` now calls
    for, and serve ``store`` from it when one is given."""
    manager = _APP_CLOUD_MANAGERS.rebind(
        config, cloud_handler, _fresh_manager_for(config)
    )
    if store is not None:
        manager.switch_store_of_the_serving_app(store, is_the_engines_redis_store)
    _cloud_followers.tell_the_followers_of_the_move(config)
    return manager
