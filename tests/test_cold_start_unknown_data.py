import logging
import os
import time
from collections.abc import Generator
from ipaddress import ip_network
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from guard_core._utils.access_control import check_ip_country
from guard_core.exceptions import GeoDatabaseLoadError
from guard_core.handlers import _retry_cadence
from guard_core.handlers._cloud_provider_registry import _encode_cached
from guard_core.handlers._cloud_range_urls import RANGE_URL_BY_PROVIDER
from guard_core.handlers.cloud_handler import (
    cloud_handler,
    fetch_aws_ip_ranges,
    fetch_azure_ip_ranges,
    fetch_digitalocean_ip_ranges,
    fetch_gcp_ip_ranges,
    fetch_linode_ip_ranges,
    fetch_vultr_ip_ranges,
)
from guard_core.handlers.ipinfo_handler import IPInfoManager
from guard_core.models import SecurityConfig
from tests.geo_fixture import CLIENT_IP, country_database_bytes

AWS_NETWORK = ip_network("198.51.100.0/24")
AWS_CLIENT = "198.51.100.7"
TEN_DAYS = 10 * 24 * 3600


class _Fixed:
    def __init__(self, factor: float) -> None:
        self.factor = factor

    def uniform(self, low: float, high: float) -> float:
        return low if self.factor < 0 else high if self.factor > 0 else 1.0


@pytest.fixture(autouse=True)
def _reset_singleton() -> Generator[None, None, None]:
    IPInfoManager._instance = None
    yield
    IPInfoManager._instance = None


def _manager(tmp_path: Path) -> IPInfoManager:
    return IPInfoManager(token="tok", db_path=tmp_path / "geo.mmdb")


def _blocking_config(manager: IPInfoManager) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        ipinfo_token="tok",
        ipinfo_db_path=manager.db_path,
        blocked_countries=["CN"],
    )


async def _verdict(manager: IPInfoManager) -> object:
    try:
        return await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)
    except GeoDatabaseLoadError:
        return "database_load_failed"


def _leave_stale_database(manager: IPInfoManager) -> None:
    manager.db_path.write_bytes(country_database_bytes("CN"))
    old = time.time() - TEN_DAYS
    os.utime(manager.db_path, (old, old))


def _source_down() -> AsyncMock:
    return AsyncMock(side_effect=RuntimeError("source unreachable"))


async def test_a_stale_database_left_on_disk_is_used_while_the_source_is_down(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    _leave_stale_database(manager)

    with patch.object(manager, "_download_database", _source_down()):
        verdict = await _verdict(manager)

    assert verdict is True
    assert manager.reader is not None


async def test_a_restart_with_the_database_on_disk_needs_no_download(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    manager.db_path.write_bytes(country_database_bytes("CN"))

    with patch.object(manager, "_download_database", _source_down()) as download:
        verdict = await _verdict(manager)

    assert verdict is True
    download.assert_not_awaited()


async def test_a_geo_outage_ends_by_itself_when_the_source_returns(
    tmp_path: Path,
) -> None:
    manager = _manager(tmp_path)
    attempts: list[int] = []

    async def source_returns_on_the_second_attempt() -> None:
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("down")
        manager.db_path.write_bytes(country_database_bytes("CN"))

    download = AsyncMock(side_effect=source_returns_on_the_second_attempt)
    with patch.object(manager, "_download_database", download):
        refused = await _verdict(manager)
        still_refused = await _verdict(manager)
        manager._last_attempt_at = time.monotonic() - 400
        passed = await _verdict(manager)

    assert refused == "database_load_failed"
    assert still_refused == "database_load_failed"
    assert download.await_count == 2
    assert passed is True


async def test_the_geo_retry_delay_doubles_to_a_cap(tmp_path: Path) -> None:
    manager = _manager(tmp_path)

    with (
        patch.object(manager, "_download_database", _source_down()) as download,
        patch.object(_retry_cadence, "_RANDOM", _Fixed(0)),
    ):
        await _verdict(manager)
        for delay in (60, 120, 240, 300, 300):
            attempts = download.await_count
            manager._last_attempt_at = time.monotonic() - (delay - 2)
            await _verdict(manager)
            assert download.await_count == attempts, f"retried before {delay} s"
            manager._last_attempt_at = time.monotonic() - (delay + 2)
            await _verdict(manager)
            assert download.await_count == attempts + 1, f"no retry after {delay} s"


def test_the_retry_jitter_stays_within_a_quarter_either_side() -> None:
    with patch.object(_retry_cadence, "_RANDOM", _Fixed(-1)):
        low = [_retry_cadence.retry_delay_seconds(n) for n in (1, 2, 9)]
    with patch.object(_retry_cadence, "_RANDOM", _Fixed(1)):
        high = [_retry_cadence.retry_delay_seconds(n) for n in (1, 2, 9)]

    assert low == [45.0, 90.0, 225.0]
    assert high == [75.0, 150.0, 375.0]
    spread = {_retry_cadence.retry_delay_seconds(3) for _ in range(20)}
    assert len(spread) > 1
    assert all(180.0 <= value <= 300.0 for value in spread)


async def test_the_geo_log_names_the_cause_the_remedies_and_what_the_code_does(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    manager = _manager(tmp_path)

    with (
        patch.object(manager, "_download_database", _source_down()),
        caplog.at_level(logging.WARNING, logger="guard_core.handlers.ipinfo"),
    ):
        await _verdict(manager)
        await _verdict(manager)

    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(messages) == 2
    for message in messages:
        assert str(manager.db_path) in message
        assert "ipinfo_db_path" in message
        assert "IPInfo token" in message
        assert manager._download_url in message
        assert "fail_secure=False" in message
        assert "retried on the first request 60 s after a failed attempt" in message
        assert "300 s" in message
        assert "25 percent" in message
        assert "call refresh()" not in message


def _stored_snapshot() -> dict[str, set[str]]:
    return {"AWS": _encode_cached({AWS_NETWORK}, {})}


class _Store:
    def __init__(self, snapshot: dict[str, set[str]]) -> None:
        self.snapshot = snapshot

    async def get(self, provider: str) -> set[str] | None:
        return self.snapshot.get(provider)

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        self.snapshot[provider] = ranges

    async def clear(self) -> None:
        self.snapshot.clear()


def _cloud_down() -> AsyncMock:
    return AsyncMock(side_effect=OSError("range url unreachable"))


async def test_a_restart_with_a_stored_snapshot_needs_no_grace_and_no_refusal() -> None:
    cloud_handler.set_store(_Store(_stored_snapshot()))

    with patch(
        "guard_core.handlers.cloud_handler._fetch_provider_ranges", _cloud_down()
    ):
        await cloud_handler.refresh({"AWS"})
    with patch.object(cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0):
        unknown = cloud_handler.providers_without_ranges({"AWS"})

    assert unknown == []
    assert cloud_handler.is_cloud_ip(AWS_CLIENT, {"AWS"}) is True


async def test_refresh_async_also_adopts_the_stored_snapshot_first() -> None:
    cloud_handler.set_store(_Store(_stored_snapshot()))
    fetch = _cloud_down()

    with patch("guard_core.handlers.cloud_handler._fetch_provider_ranges", fetch):
        await cloud_handler.refresh_async({"AWS"})

    fetch.assert_not_awaited()
    assert cloud_handler.is_cloud_ip(AWS_CLIENT, {"AWS"}) is True


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


async def test_the_cloud_log_names_the_provider_url_and_remedies_once_per_window(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with (
        patch.object(cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0),
        caplog.at_level(logging.WARNING, logger="guard_core.handlers.cloud"),
    ):
        for _ in range(5):
            cloud_handler.providers_without_ranges({"AWS"})

    messages = [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]
    assert len(messages) == 1
    message = messages[0]
    assert "AWS" in message
    assert RANGE_URL_BY_PROVIDER["AWS"] in message
    assert "allow egress to that URL" in message
    assert "cloud_ip_store" in message
    assert "Redis provides one automatically" in message
    assert "fail_secure=False" in message
    assert "retried on the first request 60 s after a failed attempt" in message
    assert "Logged once per 300 s" in message


@pytest.mark.parametrize(
    ("provider", "fetcher"),
    [
        ("AWS", fetch_aws_ip_ranges),
        ("GCP", fetch_gcp_ip_ranges),
        ("Azure", fetch_azure_ip_ranges),
        ("DigitalOcean", fetch_digitalocean_ip_ranges),
        ("Linode", fetch_linode_ip_ranges),
        ("Vultr", fetch_vultr_ip_ranges),
    ],
)
async def test_the_url_a_log_names_is_the_url_the_fetcher_requests(
    provider: str, fetcher: AsyncMock
) -> None:
    session = MagicMock()
    session.get = AsyncMock(side_effect=OSError("stop"))
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=session)
    context.__aexit__ = AsyncMock(return_value=False)

    with patch("aiohttp.ClientSession", return_value=context):
        await fetcher()

    assert session.get.call_args.args[0] == RANGE_URL_BY_PROVIDER[provider]


async def test_an_app_started_later_on_the_same_manager_still_gets_its_grace() -> None:
    first_app = SecurityConfig(enable_redis=False, block_cloud_providers={"AWS"})
    second_app = SecurityConfig(enable_redis=False, block_cloud_providers={"AWS"})
    clock = _Clock()

    with (
        patch("guard_core.handlers.cloud_handler.time", clock),
        patch.object(cloud_handler, "_empty_ranges_warned_at", {}),
    ):
        first_at_start = cloud_handler.providers_without_ranges({"AWS"}, first_app)
        clock.now += 100
        second_at_start = cloud_handler.providers_without_ranges({"AWS"}, second_app)
        clock.now += 29
        second_inside = cloud_handler.providers_without_ranges({"AWS"}, second_app)
        clock.now += 2
        second_after = cloud_handler.providers_without_ranges({"AWS"}, second_app)
        first_after = cloud_handler.providers_without_ranges({"AWS"}, first_app)

    assert first_at_start == []
    assert second_at_start == []
    assert second_inside == []
    assert second_after == ["AWS"]
    assert first_after == ["AWS"]
