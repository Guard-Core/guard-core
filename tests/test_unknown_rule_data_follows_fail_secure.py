import logging
from contextlib import AbstractContextManager
from ipaddress import ip_network
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import pytest

from guard_core._utils.access_control import check_ip_access
from guard_core.core.checks.helpers import check_route_ip_access
from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.decorators.base import RouteConfig
from guard_core.exceptions import (
    CloudRangesUnknownError,
    GeoDatabaseLoadError,
    GeoLookupFailedError,
)
from guard_core.handlers.cloud_handler import cloud_handler
from guard_core.handlers.ipinfo_handler import IPInfoManager
from guard_core.models import SecurityConfig

CLIENT = "198.51.100.7"


def _handler(tmp_path: Path, *, state: str) -> IPInfoManager:
    IPInfoManager._instance = None
    handler = IPInfoManager(token="test", db_path=tmp_path / "test.mmdb")
    handler.__dict__["ensure_database_loaded"] = AsyncMock()
    if state == "not_loaded_yet":
        return handler
    if state == "load_attempt_ended_without_a_reader":
        handler._initialization_attempted = True
        return handler
    handler.reader = Mock()
    if state == "address_not_in_the_database":
        handler.reader.get.return_value = None
    else:
        handler.reader.get.side_effect = RuntimeError("corrupt record")
    return handler


def test_the_handler_tells_the_three_states_apart(tmp_path: Path) -> None:
    assert (
        _handler(tmp_path, state="address_not_in_the_database").get_country(CLIENT)
        is None
    )
    assert _handler(tmp_path, state="not_loaded_yet").get_country(CLIENT) is None
    with pytest.raises(GeoDatabaseLoadError):
        _handler(tmp_path, state="load_attempt_ended_without_a_reader").get_country(
            CLIENT
        )
    with pytest.raises(GeoLookupFailedError) as raised:
        _handler(tmp_path, state="lookup_failed").get_country(CLIENT)
    assert isinstance(raised.value.__cause__, RuntimeError)


@pytest.mark.parametrize("fail_secure", [True, False])
@pytest.mark.parametrize(
    "state", ["load_attempt_ended_without_a_reader", "lookup_failed"]
)
async def test_the_global_country_rule_follows_fail_secure(
    tmp_path: Path, state: str, fail_secure: bool
) -> None:
    handler = _handler(tmp_path, state=state)
    config = SecurityConfig(
        blocked_countries=["XX"], fail_secure=fail_secure, geo_ip_handler=handler
    )

    result = await check_ip_access(CLIENT, config, handler)

    assert result.allowed is (not fail_secure)
    assert result.geo_failure in {"GeoDatabaseLoadError", "GeoLookupFailedError"}


@pytest.mark.parametrize("fail_secure", [True, False])
@pytest.mark.parametrize(
    "state", ["load_attempt_ended_without_a_reader", "lookup_failed"]
)
async def test_the_route_country_rule_follows_fail_secure(
    tmp_path: Path, state: str, fail_secure: bool
) -> None:
    route_config = RouteConfig()
    route_config.blocked_countries = ["XX"]
    middleware = Mock()
    middleware.config = SecurityConfig(fail_secure=fail_secure)
    middleware.geo_ip_handler = _handler(tmp_path, state=state)

    verdict = await check_route_ip_access(CLIENT, route_config, middleware)

    assert verdict is (False if fail_secure else None)


@pytest.mark.parametrize("fail_secure", [True, False])
async def test_an_address_the_database_lacks_is_no_failure_on_either_path(
    tmp_path: Path, fail_secure: bool
) -> None:
    handler = _handler(tmp_path, state="address_not_in_the_database")
    config = SecurityConfig(
        blocked_countries=["XX"], fail_secure=fail_secure, geo_ip_handler=handler
    )
    route_config = RouteConfig()
    route_config.blocked_countries = ["XX"]
    middleware = Mock()
    middleware.config = config
    middleware.geo_ip_handler = handler

    result = await check_ip_access(CLIENT, config, handler)

    assert (result.allowed, result.geo_failure) == (True, None)
    assert await check_route_ip_access(CLIENT, route_config, middleware) is None


@pytest.mark.parametrize("fail_secure", [True, False])
async def test_a_reader_still_loading_on_the_first_attempt_is_no_failure(
    tmp_path: Path, fail_secure: bool
) -> None:
    handler = _handler(tmp_path, state="not_loaded_yet")
    config = SecurityConfig(
        blocked_countries=["XX"], fail_secure=fail_secure, geo_ip_handler=handler
    )

    result = await check_ip_access(CLIENT, config, handler)

    assert (result.allowed, result.geo_failure) == (True, None)


def _cloud_pipeline(fail_secure: bool) -> SecurityCheckPipeline:
    config = SecurityConfig(ban_on_hostile_signals=False, fail_secure=fail_secure)
    config.block_cloud_providers = frozenset({"AWS"})
    middleware = Mock()
    middleware.config = config
    middleware.logger = Mock()
    middleware.event_bus = Mock()
    middleware.event_bus.send_cloud_detection_events = AsyncMock()
    middleware.event_bus.send_middleware_event = AsyncMock()
    middleware.create_error_response = AsyncMock(
        side_effect=lambda status_code, default_message: Mock(
            status_code=status_code, headers={}
        )
    )
    middleware.route_resolver = Mock()
    middleware.route_resolver.should_bypass_check = Mock(return_value=False)
    middleware.route_resolver.get_cloud_providers_to_check = Mock(return_value=["AWS"])
    return SecurityCheckPipeline([CloudProviderCheck(middleware)], config=config)


def _request() -> Mock:
    request = Mock()
    request.state = Mock()
    request.state.client_ip = CLIENT
    request.state.route_config = None
    request.state.is_whitelisted = False
    request.state.is_exempt = False
    return request


def _ranges(ranges: dict[str, set]) -> AbstractContextManager[object]:
    return patch.dict(cloud_handler.ip_ranges, ranges)


@pytest.mark.parametrize(("fail_secure", "status"), [(True, 500), (False, None)])
async def test_ranges_still_unknown_after_the_grace_follow_fail_secure(
    fail_secure: bool, status: int | None, caplog: pytest.LogCaptureFixture
) -> None:
    with (
        _ranges({"AWS": set()}),
        patch.object(cloud_handler, "_first_needed_at", 0.0),
        patch.object(cloud_handler, "_empty_ranges_warned_at", {}),
        caplog.at_level(logging.WARNING),
    ):
        response = await _cloud_pipeline(fail_secure).execute(_request())

    assert (None if response is None else response.status_code) == status
    assert any("still not loaded" in r.getMessage() for r in caplog.records)


async def test_ranges_unknown_inside_the_grace_still_pass() -> None:
    with (
        _ranges({"AWS": set()}),
        patch.object(cloud_handler, "_first_needed_at", None),
    ):
        response = await _cloud_pipeline(True).execute(_request())
        stamped = cloud_handler._first_needed_at

    assert response is None
    assert stamped is not None
    cloud_handler._first_needed_at = None


async def test_loaded_ranges_after_the_grace_decide_normally() -> None:
    with (
        _ranges({"AWS": {ip_network("203.0.113.0/24")}}),
        patch.object(cloud_handler, "_first_needed_at", 0.0),
    ):
        assert await _cloud_pipeline(True).execute(_request()) is None


async def test_the_global_cloud_rule_raises_when_ranges_stay_unknown() -> None:
    config = SecurityConfig(block_cloud_providers={"AWS"}, ban_on_hostile_signals=False)
    with (
        _ranges({"AWS": set()}),
        patch.object(cloud_handler, "_first_needed_at", 0.0),
        patch.object(cloud_handler, "_empty_ranges_warned_at", {}),
        pytest.raises(CloudRangesUnknownError),
    ):
        await check_ip_access(CLIENT, config)
