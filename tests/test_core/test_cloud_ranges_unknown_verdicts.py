from ipaddress import ip_network
from itertools import permutations
from unittest.mock import AsyncMock, Mock, patch

import pytest

from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.exceptions import CloudRangesUnknownError
from guard_core.handlers import _cloud_provider_registry as registry
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.models import SecurityConfig


@pytest.fixture(autouse=True)
def _a_block_is_a_response(monkeypatch: pytest.MonkeyPatch) -> None:
    # The verdict under test is whether the check blocks, not how it logs the block.
    monkeypatch.setattr(
        CloudProviderCheck,
        "_block_the_cloud_client",
        AsyncMock(return_value=Mock(status_code=403)),
    )


_ROUTES = {"aws": ["AWS"], "gcp": ["GCP"], "both": ["AWS", "GCP"]}
_PAST_GRACE = -1.0
_INSIDE_GRACE = 3600.0


def _check(routes: list[list[str]]) -> CloudProviderCheck:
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
    middleware.route_resolver.get_cloud_providers_to_check = Mock(side_effect=routes)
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


async def _verdicts_of_routes(
    order: tuple[str, ...], grace: float, client_ip: str
) -> dict[str, str]:
    check = _check([_ROUTES[name] for name in order])
    verdicts: dict[str, str] = {}
    with (
        patch.dict(
            check.cloud_handler.ip_ranges,
            {"AWS": set(), "GCP": {ip_network("203.0.113.0/24")}},
        ),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", grace),
    ):
        for name in order:
            verdicts[name] = await _verdict(check, client_ip)
    return verdicts


_VERDICTS_OF_ROUTES = {
    (_PAST_GRACE, "203.0.113.5"): {"aws": "raised", "gcp": "blocked", "both": "raised"},
    (_PAST_GRACE, "not-an-ip"): {"aws": "raised", "gcp": "passed", "both": "raised"},
    (_INSIDE_GRACE, "203.0.113.5"): {
        "aws": "passed",
        "gcp": "blocked",
        "both": "blocked",
    },
    (_INSIDE_GRACE, "not-an-ip"): {"aws": "passed", "gcp": "passed", "both": "passed"},
}


@pytest.mark.parametrize(("grace", "client_ip"), sorted(_VERDICTS_OF_ROUTES))
async def test_a_route_blocking_another_provider_set_gets_its_own_verdict_in_any_order(
    grace: float, client_ip: str
) -> None:
    expected = _VERDICTS_OF_ROUTES[(grace, client_ip)]
    for order in permutations(_ROUTES):
        verdicts = await _verdicts_of_routes(order, grace, client_ip)
        assert verdicts == {name: expected[name] for name in order}, order


@pytest.mark.parametrize("providers", [["Azure"], ["AWS", "Azure"]])
async def test_a_blocked_provider_absent_from_ip_ranges_counts_as_lacking(
    providers: list[str],
) -> None:
    check = _check([providers, providers])
    with (
        patch.dict(
            check.cloud_handler.ip_ranges,
            {"AWS": {ip_network("203.0.113.0/24")}},
        ),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", _PAST_GRACE),
    ):
        check.cloud_handler.ip_ranges.pop("Azure", None)
        assert await _verdict(check, "198.51.100.7") == "raised"
        assert await _verdict(check, "not-an-ip") == "raised"


@pytest.mark.parametrize("client_ip", ["198.51.100.7", "not-an-ip"])
async def test_a_provider_absent_from_ip_ranges_passes_inside_the_grace(
    client_ip: str,
) -> None:
    check = _check([["Azure"]])
    with patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", _INSIDE_GRACE):
        check.cloud_handler.ip_ranges.pop("Azure", None)
        assert await _verdict(check, client_ip) == "passed"


@pytest.mark.parametrize("client_ip", ["198.51.100.7", "not-an-ip"])
async def test_the_raise_names_the_lacking_providers_in_sorted_order(
    client_ip: str,
) -> None:
    check = _check([["GCP", "AWS", "Azure"]] * 2)
    with (
        patch.dict(
            check.cloud_handler.ip_ranges,
            {"AWS": set(), "Azure": {ip_network("203.0.113.0/24")}},
        ),
        patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", _PAST_GRACE),
    ):
        for _ in range(2):
            with pytest.raises(CloudRangesUnknownError) as raised:
                await check.check(_request(client_ip))
            assert raised.value.providers == ["AWS", "GCP"]
            assert (
                str(raised.value)
                == "cloud provider ranges are not loaded for: AWS, GCP"
            )
            assert raised.value.detail == (
                "cloud provider ranges are not loaded for: AWS, GCP"
            )


@pytest.mark.parametrize("first", ["203.0.113.5", "not-an-ip"])
@pytest.mark.parametrize("second", ["203.0.113.5", "not-an-ip", "198.51.100.7"])
@pytest.mark.parametrize("grace", [_PAST_GRACE, _INSIDE_GRACE])
async def test_no_request_verdict_depends_on_an_earlier_request(
    first: str, second: str, grace: float
) -> None:
    async def verdict_of(*client_ips: str) -> str:
        check = _check([["AWS", "GCP"]] * len(client_ips))
        with (
            patch.dict(
                check.cloud_handler.ip_ranges,
                {"AWS": set(), "GCP": {ip_network("203.0.113.0/24")}},
            ),
            patch.object(check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", grace),
        ):
            verdicts = [await _verdict(check, ip) for ip in client_ips]
        return verdicts[-1]

    assert await verdict_of(first, second) == await verdict_of(second)
    assert not hasattr(CloudManager, "_empty_ranges_seen")


async def test_the_selector_memo_changes_no_verdict_and_is_a_pure_map() -> None:
    selectors = {"AWS:!us-east-1", "GCP", "AWS:!eu-west-1"}
    blocked, carveouts = registry._parse_cloud_selectors(selectors)
    carved = {
        f"{provider}:!{region}"
        for provider, regions in carveouts.items()
        for region in regions
    }
    assert (blocked, carved, {"AWS"}) == registry._parsed_cloud_selectors.__wrapped__(
        frozenset(selectors)
    )
    assert registry._parse_cloud_selectors(
        list(selectors)
    ) == registry._parse_cloud_selectors(selectors)

    async def verdicts(clear_between: bool) -> list[str]:
        check = _check([["AWS", "GCP"]] * 6)
        seen = []
        with (
            patch.dict(
                check.cloud_handler.ip_ranges,
                {"AWS": set(), "GCP": {ip_network("203.0.113.0/24")}},
            ),
            patch.object(
                check.cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", _PAST_GRACE
            ),
        ):
            for client_ip in ["203.0.113.5", "not-an-ip", "198.51.100.7"] * 2:
                if clear_between:
                    registry._parsed_cloud_selectors.cache_clear()
                seen.append(await _verdict(check, client_ip))
        return seen

    assert await verdicts(True) == await verdicts(False)
