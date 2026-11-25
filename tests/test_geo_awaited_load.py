import asyncio
import gc
import weakref
from collections.abc import Generator
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from guard_core._utils.access_control import check_ip_country
from guard_core.core.checks.base import SecurityCheck
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.exceptions import GeoDatabaseLoadError, GuardRedisError
from guard_core.handlers.ipinfo_handler import IPInfoManager
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse
from tests.bounded_threads import assert_task_finished
from tests.geo_fixture import CLIENT_IP, country_database_bytes


async def _verdict(ip: str, config: SecurityConfig, manager: IPInfoManager) -> object:
    try:
        return await check_ip_country(ip, config, manager)
    except GeoDatabaseLoadError:
        return "database_load_failed"


@pytest.fixture(autouse=True)
def _reset_singleton() -> Generator[None, None, None]:
    IPInfoManager._instance = None
    yield
    IPInfoManager._instance = None


def _blocking_config(manager: IPInfoManager) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        ipinfo_token="tok",
        ipinfo_db_path=manager.db_path,
        blocked_countries=["CN"],
    )


def _allow_list_config(manager: IPInfoManager) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        ipinfo_token="tok",
        ipinfo_db_path=manager.db_path,
        whitelist_countries=["CN"],
    )


def _manager_without_database(tmp_path: Path) -> IPInfoManager:
    return IPInfoManager(token="tok", db_path=tmp_path / "geo.mmdb")


def _manager_with_local_file(tmp_path: Path, country: str = "CN") -> IPInfoManager:
    db_path = tmp_path / "geo.mmdb"
    db_path.write_bytes(country_database_bytes(country))
    return IPInfoManager(token="tok", db_path=db_path)


def _gated_download(
    manager: IPInfoManager, started: asyncio.Event, release: asyncio.Event
) -> AsyncMock:
    async def download() -> None:
        started.set()
        await release.wait()
        manager.db_path.write_bytes(country_database_bytes("CN"))

    return AsyncMock(side_effect=download)


async def test_the_first_request_enforces_a_blocked_country_from_a_local_file(
    tmp_path: Path,
) -> None:
    manager = _manager_with_local_file(tmp_path)

    blocked = await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)

    assert blocked is True


async def test_the_first_request_allows_a_whitelisted_country_from_a_local_file(
    tmp_path: Path,
) -> None:
    manager = _manager_with_local_file(tmp_path)

    blocked = await check_ip_country(CLIENT_IP, _allow_list_config(manager), manager)

    assert blocked is False


async def test_the_first_request_enforces_a_blocked_country_from_a_download(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)
    started, release = asyncio.Event(), asyncio.Event()
    release.set()
    download = _gated_download(manager, started, release)

    with patch.object(manager, "_download_database", download):
        blocked = await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)

    assert blocked is True
    assert download.await_count == 1


async def test_a_failing_download_is_attempted_once_per_backoff_window(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)
    download = AsyncMock(side_effect=RuntimeError("network down"))

    with patch.object(manager, "_download_database", download):
        denied = [
            await _verdict(CLIENT_IP, _allow_list_config(manager), manager)
            for _ in range(5)
        ]
        allowed = [
            await _verdict(CLIENT_IP, _blocking_config(manager), manager)
            for _ in range(5)
        ]

    assert denied == ["database_load_failed"] * 5
    assert allowed == ["database_load_failed"] * 5
    assert download.await_count == 1
    assert manager._last_load_error is None


async def test_a_load_that_fails_at_startup_is_retried_after_the_backoff(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)
    manager._RETRY_BACKOFF_SECONDS = 0.2

    with patch.object(
        manager, "_download_database", AsyncMock(side_effect=RuntimeError("down"))
    ):
        await manager.initialize()
    manager.db_path.write_bytes(country_database_bytes("CN"))

    within_the_backoff = await _verdict(CLIENT_IP, _blocking_config(manager), manager)
    await asyncio.sleep(0.3)
    after_the_backoff = await _verdict(CLIENT_IP, _blocking_config(manager), manager)

    assert within_the_backoff == "database_load_failed"
    assert after_the_backoff is True


async def test_a_download_that_does_not_open_counts_as_a_failed_attempt(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)

    async def download_garbage() -> None:
        manager.db_path.write_bytes(b"not a database")

    download = AsyncMock(side_effect=download_garbage)

    with patch.object(manager, "_download_database", download):
        verdicts = [
            await _verdict(CLIENT_IP, _allow_list_config(manager), manager)
            for _ in range(3)
        ]

    assert verdicts == ["database_load_failed"] * 3
    assert download.await_count == 1
    assert manager.reader is None
    assert not manager.db_path.exists()


async def test_a_request_after_a_failed_attempt_retries_once_the_backoff_ends(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)
    manager._RETRY_BACKOFF_SECONDS = 0.0
    download = AsyncMock(side_effect=RuntimeError("network down"))

    with patch.object(manager, "_download_database", download):
        for _ in range(3):
            await _verdict(CLIENT_IP, _allow_list_config(manager), manager)

    assert download.await_count == 3


def _broken_load() -> AsyncMock:
    return AsyncMock(side_effect=OSError("disk gone"))


class _LoadBuffer:
    pass


async def test_a_load_that_raises_fails_every_country_check_inside_the_backoff(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    manager = _manager_without_database(tmp_path)
    broken = _broken_load()

    with patch.object(manager, "_adopt_redis_copy", broken):
        for config in (_blocking_config(manager), _allow_list_config(manager)):
            with pytest.raises(GeoDatabaseLoadError) as raised:
                await check_ip_country(CLIENT_IP, config, manager)
            assert str(raised.value) == "GeoIP database load failed: OSError: disk gone"
            assert not isinstance(raised.value, GuardRedisError)

    assert broken.await_count == 1
    assert any("Background GeoIP database load failed" in m for m in caplog.messages)


async def test_a_failed_load_keeps_no_exception_or_its_frames_alive(
    tmp_path: Path,
) -> None:
    manager = _manager_without_database(tmp_path)
    held: list[weakref.ref[_LoadBuffer]] = []

    async def load_holding_a_buffer() -> bool:
        buffer = _LoadBuffer()
        held.append(weakref.ref(buffer))
        raise OSError("disk gone")

    load = AsyncMock(side_effect=load_holding_a_buffer)
    with patch.object(manager, "_adopt_redis_copy", load):
        with patch.object(manager.logger, "propagate", False):
            with pytest.raises(GeoDatabaseLoadError):
                await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)
    gc.collect()

    assert manager._last_load_error == "OSError: disk gone"
    assert held[0]() is None


async def test_a_raising_load_recovers_once_the_backoff_ends(tmp_path: Path) -> None:
    manager = _manager_without_database(tmp_path)
    manager._RETRY_BACKOFF_SECONDS = 0.2

    with patch.object(manager, "_adopt_redis_copy", _broken_load()):
        with pytest.raises(GeoDatabaseLoadError):
            await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)
    manager.db_path.write_bytes(country_database_bytes("CN"))

    with pytest.raises(GeoDatabaseLoadError):
        await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)
    await asyncio.sleep(0.3)
    blocked = await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)

    assert blocked is True
    assert manager._last_load_error is None


class _CountryCheck(SecurityCheck):
    def __init__(self, middleware: Mock, manager: IPInfoManager) -> None:
        super().__init__(middleware)
        self._manager = manager

    @property
    def check_name(self) -> str:
        return "ip_security"

    async def check(self, request: GuardRequest) -> GuardResponse | None:
        await check_ip_country(CLIENT_IP, self.config, self._manager)
        return None


async def _pipeline_verdict(manager: IPInfoManager, **fields: object) -> AsyncMock:
    config = SecurityConfig(
        enable_redis=False,
        ipinfo_token="tok",
        ipinfo_db_path=manager.db_path,
        blocked_countries=["CN"],
        **fields,
    )
    error_response = AsyncMock(return_value=Mock(status_code=500))
    middleware = Mock()
    middleware.config = config
    middleware.logger = Mock()
    middleware.create_error_response = error_response
    request = Mock()
    request.url_path = "/x"
    request.method = "GET"
    request.state = type("S", (), {})()
    pipeline = SecurityCheckPipeline([_CountryCheck(middleware, manager)])
    await pipeline.execute(request)
    return error_response


@pytest.mark.parametrize(
    ("fields", "blocked"),
    [
        ({"fail_secure": True}, True),
        ({"fail_secure": True, "redis_fail_open": True}, True),
        ({"fail_secure": False}, False),
    ],
)
async def test_a_raising_load_answers_as_fail_secure_says(
    tmp_path: Path, fields: dict[str, bool], blocked: bool
) -> None:
    manager = _manager_without_database(tmp_path)

    with patch.object(manager, "_adopt_redis_copy", _broken_load()):
        first = await _pipeline_verdict(manager, **fields)
        inside_the_backoff = await _pipeline_verdict(manager, **fields)

    for error_response in (first, inside_the_backoff):
        if blocked:
            error_response.assert_awaited_once_with(500, "Security check failed")
        else:
            error_response.assert_not_awaited()


async def test_a_failed_stale_refresh_is_not_retried_inside_the_backoff(
    tmp_path: Path,
) -> None:
    manager = _manager_with_local_file(tmp_path)
    await manager.initialize()
    download = AsyncMock(side_effect=RuntimeError("network down"))

    with patch.object(manager, "_download_database", download):
        manager._mark_refresh_due()
        manager.get_country(CLIENT_IP)
        task = manager._background_task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        assert_task_finished(task, 5)
        manager.get_country(CLIENT_IP)

    assert download.await_count == 1
    assert await check_ip_country(CLIENT_IP, _blocking_config(manager), manager)


async def test_a_loaded_database_is_not_loaded_again(tmp_path: Path) -> None:
    manager = _manager_with_local_file(tmp_path)
    await manager.initialize()
    load = AsyncMock()

    with patch.object(manager, "_initialize_database", load):
        await manager.ensure_database_loaded()

    assert load.await_count == 0
