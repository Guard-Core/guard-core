from __future__ import annotations

import asyncio
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING

from guard_core._misconfiguration_kinds import (
    K_IPINFO_DOWNLOAD_URL_IGNORED,
    kinds_log_extra,
)
from guard_core._utils.sensitive_names import masking_tracebacks
from guard_core.core.events.event_types import (
    EVENT_GEO_LOOKUP_FAILED,
)
from guard_core.exceptions import GeoDatabaseLoadError, GeoLookupFailedError
from guard_core.handlers._downloader import require_downloader_installed
from guard_core.handlers._ipinfo_background import IpInfoBackgroundMixin
from guard_core.handlers._ipinfo_database_file import IpInfoDatabaseFileMixin
from guard_core.handlers._ipinfo_download import IpInfoDownloadMixin
from guard_core.handlers._ipinfo_events import IpInfoEventsMixin
from guard_core.handlers._ipinfo_redis_copy import IpInfoRedisCopyMixin
from guard_core.handlers._retry_cadence import describe_retry_cadence
from guard_core.protocols.agent_protocol import AgentHandlerProtocol
from guard_core.protocols.redis_protocol import RedisHandlerProtocol

if TYPE_CHECKING:
    from maxminddb import Reader


def _describe_download_error(exc: BaseException) -> str:
    status = getattr(exc, "status", None)
    if status is None:
        response = getattr(exc, "response", None)
        status = getattr(response, "status_code", None)
    if isinstance(status, int):
        return f"{type(exc).__name__} (HTTP {status})"
    return type(exc).__name__


class IPInfoManager(
    IpInfoDatabaseFileMixin,
    IpInfoBackgroundMixin,
    IpInfoRedisCopyMixin,
    IpInfoEventsMixin,
    IpInfoDownloadMixin,
):
    _instance = None
    _by_path: dict[Path, IPInfoManager] = {}
    _warned_ignored_urls: set[tuple[Path, str]] = set()
    _download_retries: int = 3
    _download_url: str = "https://ipinfo.io/data/free/country_asn.mmdb"
    _download_connect_timeout: float = 30
    _download_read_timeout: float = 30
    _download_total_timeout: float = 300
    _download_max_bytes: int = 134217728
    token: str
    db_path: Path
    reader: Reader | None = None
    redis_handler: RedisHandlerProtocol | None = None
    agent_handler: AgentHandlerProtocol | None = None
    logger: logging.Logger
    _max_age: int
    last_refreshed: datetime | None = None
    _initialization_attempted: bool = False
    _RETRY_BACKOFF_SECONDS: float = 60.0
    _last_attempt_at: float | None = None
    _consecutive_failures: int = 0
    _retry_delay: float = _RETRY_BACKOFF_SECONDS
    _background_in_flight: bool = False
    _background_task: asyncio.Task[None] | None = None
    _refresh_due: bool = False
    _staleness_timer: threading.Timer | None = None
    # longer than _download_total_timeout, so the lock outlives the slowest download
    _DOWNLOAD_LOCK_SECONDS = 360
    _UNAVAILABLE_WARNING_INTERVAL_SECONDS = 60.0
    _last_unavailable_warning_at: float | None = None

    def __new__(
        cls: type[IPInfoManager],
        token: str,
        db_path: Path | None = None,
        max_age: int = 86400,
        download_url: str | None = None,
    ) -> IPInfoManager:
        if not token:
            raise ValueError("IPInfo token is required!")

        path = db_path or Path("data/ipinfo/country_asn.mmdb")
        if cls._instance is None:
            cls._by_path = {}
            cls._warned_ignored_urls = set()
        key = path.resolve()
        manager = cls._by_path.get(key)
        if manager is None:
            manager = cls._fresh(token, path, max_age, download_url)
            cls._by_path[key] = manager
            if cls._instance is None:
                cls._instance = manager
        else:
            manager._max_age = min(manager._max_age, max_age)
            cls._warn_once_if_download_url_ignored(manager, key, download_url)
        return manager

    @classmethod
    def _warn_once_if_download_url_ignored(
        cls: type[IPInfoManager],
        manager: IPInfoManager,
        key: Path,
        download_url: str | None,
    ) -> None:
        if download_url is None or download_url == manager._download_url:
            return
        if (key, download_url) in cls._warned_ignored_urls:
            return
        cls._warned_ignored_urls.add((key, download_url))
        manager.logger.warning(
            "ipinfo_download_url %s is ignored for %s, which already downloads "
            "from %s: one database file has one source URL",
            download_url,
            key,
            manager._download_url,
            extra=kinds_log_extra(K_IPINFO_DOWNLOAD_URL_IGNORED, download_url),
        )

    @classmethod
    def _fresh(
        cls: type[IPInfoManager],
        token: str,
        db_path: Path,
        max_age: int,
        download_url: str | None = None,
    ) -> IPInfoManager:
        instance = super().__new__(cls)
        if download_url is not None:
            instance._download_url = download_url
        instance.token = token
        instance.db_path = db_path
        instance.reader = None
        instance.redis_handler = None
        instance.agent_handler = None
        instance.logger = masking_tracebacks(
            logging.getLogger("guard_core.handlers.ipinfo")
        )
        instance._max_age = max_age
        instance.last_refreshed = None
        instance._initialization_attempted = False
        instance._last_attempt_at = None
        instance._consecutive_failures = 0
        instance._retry_delay = instance._RETRY_BACKOFF_SECONDS
        instance._background_in_flight = False
        instance._background_task = None
        instance._refresh_due = False
        instance._staleness_timer = None
        return instance

    @property
    def is_initialized(self) -> bool:
        return self.reader is not None

    @property
    def entry_count(self) -> int:
        if self.reader is None:
            return 0
        return self.reader.metadata().node_count

    def get_status(self) -> dict[str, bool | int | datetime | None]:
        return {
            "ready": self.is_initialized,
            "last_refreshed": self.last_refreshed,
            "entries": self.entry_count,
        }

    async def initialize_agent(self, agent_handler: AgentHandlerProtocol) -> None:
        self.agent_handler = agent_handler

    def _apply_opened_reader(self, reader: Reader | None) -> None:
        if reader is not None:
            self.reader = reader
            self.last_refreshed = datetime.now(timezone.utc)
            self._refresh_due = False
            self._arm_staleness_timer()

    async def initialize(self) -> None:
        await asyncio.shield(self._start_or_join_load(self._initialize_database))

    async def _initialize_database(self) -> None:
        try:
            os.makedirs(self.db_path.parent, exist_ok=True)
            self._remove_stale_temp_files()

            if await self._adopt_redis_copy():
                return

            try:
                if not self.db_path.exists() or self._is_db_outdated():
                    await self._download_database()
            except Exception as e:
                self.logger.error(
                    "IPInfo database download failed, using the file on disk if "
                    f"there is one: {_describe_download_error(e)}"
                )
                if self.agent_handler:
                    await self._send_geo_event(
                        event_type=EVENT_GEO_LOOKUP_FAILED,
                        ip_address="system",
                        action_taken="database_download_failed",
                        reason=(
                            "Failed to download IPInfo database: "
                            f"{_describe_download_error(e)}"
                        ),
                    )
                # persisted data first: a file an earlier load left is used even
                # when it is out of date and the source is down
                if self.reader is None and self.db_path.exists():
                    self._apply_opened_reader(self._open_database_or_none())
                self._warn_country_rules_without_database()
                return

            if self.db_path.exists():
                self._apply_opened_reader(self._open_database_or_none())
            self._warn_country_rules_without_database()
        finally:
            self._initialization_attempted = True

    def _unavailable_remedy(self) -> str:
        cadence = describe_retry_cadence(self._RETRY_BACKOFF_SECONDS)
        return (
            f"The database file is {self.db_path}. Remedies: persist "
            "ipinfo_db_path across restarts (default data/ipinfo/country_asn.mmdb) "
            "so the last database is used while the source is down; check the "
            f"IPInfo token and egress to {self._download_url}; or set "
            f"fail_secure=False. The load is {cadence}."
        )

    def _warn_country_rules_without_database(self) -> None:
        if self.reader is not None:
            return
        self.logger.warning(
            "No GeoIP database is loaded: a country rule cannot be evaluated, so "
            "fail_secure answers every request it applies to (denied when it is "
            "on, passed when it is off). %s",
            self._unavailable_remedy(),
        )

    async def _download_database(self) -> None:
        if not await self._claim_download_lock():
            self.logger.info(
                "Another worker is downloading the GeoIP database, "
                "its copy is picked up from Redis on the next attempt"
            )
            return
        try:
            await self._fetch_and_store_database()
        finally:
            await self._release_download_lock(self._copy_handlers())

    async def _download_database_file(self, headers: dict[str, str]) -> None:
        import aiohttp

        tmp_path = self._database_tmp_path()
        try:
            with open(tmp_path, "wb") as sink:
                async with aiohttp.ClientSession() as session:
                    await self._download_body(session, headers, sink)
        except Exception:
            tmp_path.unlink(missing_ok=True)
            raise
        self._install_database_file(tmp_path)

    async def _fetch_and_store_database(self) -> None:
        headers = {"Authorization": f"Bearer {self.token}"}
        retries = self._download_retries
        backoff = 1

        require_downloader_installed("geo", "Downloading the GeoIP database")

        for attempt in range(retries):
            try:
                await self._download_database_file(headers)
                await self._cache_database_in_redis()
                return
            except Exception:
                if attempt == retries - 1:
                    raise
                await self._sleep(backoff)
                backoff *= 2

    async def _sleep(self, seconds: float) -> None:
        await asyncio.sleep(seconds)

    def _is_db_outdated(self) -> bool:
        if not self.db_path.exists():
            return True

        age = time.time() - self.db_path.stat().st_mtime
        return age > self._max_age

    def _warn_reader_unavailable(self, ip: str) -> None:
        # one line a minute, without the client address: every lookup while the
        # database is down would otherwise log one line per request, with the IP
        now = time.monotonic()
        last = self._last_unavailable_warning_at
        if last is not None and now - last < self._UNAVAILABLE_WARNING_INTERVAL_SECONDS:
            return
        self._last_unavailable_warning_at = now
        if self._initialization_attempted:
            self.logger.warning(
                "Geo-IP reader unavailable after a failed initialization "
                "attempt; the country of %s cannot be determined and fail_secure "
                "answers the request. %s",
                "the requesting client",
                self._unavailable_remedy(),
            )
        else:
            self.logger.warning(
                "Geo-IP reader uninitialized; returning None for %s",
                "the requesting client",
            )

    def get_country(self, ip: str) -> str | None:
        """The country of ``ip``, with three outcomes told apart. An address the
        database does not hold is ``None``. A reader that is not loaded yet is
        ``None`` until the first load attempt ends, then ``GeoDatabaseLoadError``.
        A lookup that raised is ``GeoLookupFailedError``. ``fail_secure`` answers the
        two errors, on the global country rules and on a route's."""
        if not self.reader:
            self._warn_reader_unavailable(ip)
            if self._initialization_attempted:
                raise GeoDatabaseLoadError("no GeoIP database is loaded")
            return None

        if self._refresh_due:
            self.schedule_database_load()

        try:
            result = self.reader.get(ip)
        except Exception as e:
            self._report_lookup_failed(ip, e)
            raise GeoLookupFailedError(type(e).__name__) from e
        if not isinstance(result, dict):
            return None
        if "country_code" in result:
            country = result["country_code"]
        elif "country" in result:
            country = result["country"]
        else:
            return None
        return str(country) if country is not None else None

    def _report_lookup_failed(self, ip: str, error: Exception) -> None:
        if not self.agent_handler:
            return
        import asyncio

        coro = self._send_geo_event(
            event_type=EVENT_GEO_LOOKUP_FAILED,
            ip_address=ip,
            action_taken="lookup_failed",
            reason=f"Geographic lookup failed: {type(error).__name__}",
        )
        try:
            asyncio.create_task(coro)
        except Exception:
            coro.close()

    def close(self) -> None:
        self._cancel_staleness_timer()
        if self.reader:
            self.reader.close()

    async def refresh(self) -> None:
        await asyncio.shield(self._start_or_join_load(self._refresh_database))

    async def _refresh_database(self) -> None:
        try:
            if await self._adopt_redis_copy():
                return
            await self._download_database()
        except Exception as e:
            self.logger.error(f"IPInfo refresh failed: {_describe_download_error(e)}")
            return
        finally:
            self._initialization_attempted = True

        if not self.db_path.exists():
            return

        self._apply_opened_reader(self._open_database_or_none())

    async def initialize_redis(self, redis_handler: RedisHandlerProtocol) -> None:
        self._bind_redis_handler(redis_handler)
        await self.initialize()
