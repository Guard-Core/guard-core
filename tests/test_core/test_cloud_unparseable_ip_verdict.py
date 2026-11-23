from ipaddress import ip_network
from unittest.mock import AsyncMock, Mock, patch

from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.exceptions import CloudRangesUnknownError
from guard_core.models import SecurityConfig


def _check(providers: Mock) -> CloudProviderCheck:
    config = SecurityConfig(enable_redis=False, block_cloud_providers={"AWS"})
    middleware = Mock()
    middleware.config = config
    middleware.logger = Mock()
    middleware.event_bus = Mock()
    middleware.event_bus.send_cloud_detection_events = AsyncMock()
    middleware.event_bus.send_middleware_event = AsyncMock()
    middleware.create_error_response = AsyncMock(return_value=Mock(status_code=403))
    middleware.route_resolver = Mock()
    middleware.route_resolver.should_bypass_check = Mock(return_value=False)
    middleware.route_resolver.get_cloud_providers_to_check = providers
    return CloudProviderCheck(middleware)


def _request(client_ip: str) -> Mock:
    request = Mock()
    request.state = Mock()
    request.state.client_ip = client_ip
    request.state.route_config = None
    request.state.is_whitelisted = False
    request.state.is_exempt = False
    return request


async def _verdict(check: CloudProviderCheck, client_ip: str) -> str:
    try:
        response = await check.check(_request(client_ip))
    except CloudRangesUnknownError:
        return "raised"
    return "passed" if response is None else "blocked"


async def test_an_unparseable_ip_as_the_first_request_raises_past_grace() -> None:
    check = _check(Mock(return_value={"AWS"}))
    with (
        patch.dict(check.cloud_handler.ip_ranges, {"AWS": set()}),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0),
    ):
        assert await _verdict(check, "not-an-ip") == "raised"


async def test_an_unparseable_ip_after_other_requests_still_raises() -> None:
    check = _check(Mock(side_effect=[{"AWS"}, {"GCP"}, {"AWS"}]))
    with (
        patch.dict(
            check.cloud_handler.ip_ranges,
            {"AWS": set(), "GCP": {ip_network("203.0.113.0/24")}},
        ),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0),
    ):
        assert await _verdict(check, "1.2.3.4") == "raised"
        assert await _verdict(check, "5.6.7.8") == "passed"
        assert await _verdict(check, "not-an-ip") == "raised"


async def test_an_unparseable_ip_passes_inside_the_grace_whatever_came_before() -> None:
    check = _check(Mock(return_value={"AWS"}))
    with (
        patch.dict(check.cloud_handler.ip_ranges, {"AWS": set()}),
    ):
        assert await _verdict(check, "1.2.3.4") == "passed"
        assert await _verdict(check, "not-an-ip") == "passed"


async def test_an_unparseable_ip_passes_past_grace_when_the_ranges_are_loaded() -> None:
    check = _check(Mock(return_value={"AWS"}))
    with (
        patch.dict(
            check.cloud_handler.ip_ranges,
            {"AWS": {ip_network("203.0.113.0/24")}},
        ),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0),
    ):
        assert await _verdict(check, "not-an-ip") == "passed"
