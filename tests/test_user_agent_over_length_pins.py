"""The 512-octet rule: a header over 512 wire octets is blocked as over_length while
a configured pattern needs a scan, through the same decision paths as any user-agent
block (passive mode, exemptions, ban signal, access-control precedence)."""

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from guard_core._utils.access_control import is_user_agent_allowed
from guard_core.core.checks.helpers import check_user_agent_allowed
from guard_core.core.checks.implementations.user_agent import UserAgentCheck
from guard_core.decorators.base import RouteConfig
from guard_core.models import SecurityConfig
from tests.conftest import MockGuardRequest, MockGuardResponse

_IMPL = "guard_core.core.checks.implementations.user_agent"
SCAN = ["badbot"]
KIND_OVER_LENGTH = "blocked_user_agents.over_length"


def _octets_of(header: str) -> int:
    try:
        return len(header.encode("latin-1"))
    except UnicodeEncodeError:
        return len(header.encode("utf-8", "surrogatepass"))


def _config(patterns: list[str]) -> SecurityConfig:
    return SecurityConfig(enable_redis=False, blocked_user_agents=patterns)


@pytest.mark.parametrize(
    ("header", "octets"),
    [
        ("a" * 512, 512),
        ("a" * 513, 513),
        ("\u00e9" * 512, 512),
        ("\u00e9" * 513, 513),
        ("\u00e9" * 255 + "\u20ac", 513),
        ("\u00e9" * 254 + "\u20ac", 511),
        ("\u20ac" * 170, 510),
        ("\u20ac" * 171, 513),
        ("\U0001f600" * 128, 512),
        ("\U0001f600" * 129, 516),
        ("\u00e9" * 256 + "\u20ac", 515),
        ("\u20ac" * 512, 1536),
    ],
)
async def test_the_unit_is_wire_octets_not_characters_or_utf16_units(
    header: str, octets: int
) -> None:
    assert _octets_of(header) == octets
    assert await is_user_agent_allowed(header, _config(SCAN)) is (octets <= 512)


async def test_a_pattern_that_needs_no_scan_never_triggers_over_length() -> None:
    for pattern in ["^curl/", "curl$", "^-$", "^$", r"^(a|b)c$"]:
        assert await is_user_agent_allowed("x" * 8192, _config([pattern]))
    assert not await is_user_agent_allowed("curl/8" + "x" * 8192, _config(["^curl/"]))
    assert not await is_user_agent_allowed("x" * 513, _config(["^curl/", "badbot"]))


async def test_no_pattern_means_no_verdict_at_any_length() -> None:
    assert await is_user_agent_allowed("x" * 8192, _config([]))


def _middleware(passive_mode: bool = False, **overrides: object) -> MagicMock:
    mw = MagicMock()
    mw.config = SecurityConfig(
        enable_redis=False, passive_mode=passive_mode, **overrides
    )
    mw.logger = MagicMock()
    mw.event_bus = MagicMock()
    mw.event_bus.send_middleware_event = AsyncMock()
    mw.create_error_response = AsyncMock(return_value=MockGuardResponse("error", 403))
    return mw


def _request(header: str, **state: object) -> MockGuardRequest:
    request = MockGuardRequest(headers={"User-Agent": header})
    request.state.is_whitelisted = False
    for key, value in state.items():
        setattr(request.state, key, value)
    return request


async def test_an_over_length_header_is_denied_and_the_event_carries_the_length() -> (
    None
):
    mw = _middleware(blocked_user_agents=SCAN)
    check = UserAgentCheck(mw)

    with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock) as logged:
        with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock) as ban:
            response = await check.check(_request("a" * 600))

    assert response is not None
    assert mw.event_bus.send_middleware_event.await_args is not None
    event = mw.event_bus.send_middleware_event.await_args.kwargs
    assert event["user_agent_octets"] == 600
    assert event["violation_kind"] == KIND_OVER_LENGTH
    assert event["user_agent"] == "(over_length, 600 octets)"
    assert logged.await_args is not None
    assert logged.await_args.kwargs["reason"] == (
        "Blocked user agent: (over_length, 600 octets)"
    )
    ban.assert_awaited_once()
    assert ban.await_args is not None
    assert ban.await_args.args[2:] == (
        "user_agent",
        "Blocked user agent: (over_length, 600 octets)",
        "user_agent",
    )


async def test_the_ban_signal_of_over_length_equals_that_of_a_normal_block() -> None:
    signals = []
    for header in ["a" * 600, "badbot"]:
        mw = _middleware(blocked_user_agents=SCAN)
        with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock):
            with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock) as ban:
                await UserAgentCheck(mw).check(_request(header))
        assert ban.await_args is not None
        signals.append((ban.await_args.args[2], ban.await_args.args[4]))

    assert signals[0] == signals[1] == ("user_agent", "user_agent")


async def test_passive_mode_logs_over_length_and_does_not_block() -> None:
    mw = _middleware(passive_mode=True, blocked_user_agents=SCAN)

    with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock) as logged:
        with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock) as ban:
            response = await UserAgentCheck(mw).check(_request("a" * 600))

    assert response is None
    assert logged.await_args is not None
    assert logged.await_args.kwargs["passive_mode"] is True
    ban.assert_not_awaited()
    assert mw.event_bus.send_middleware_event.await_args is not None
    event = mw.event_bus.send_middleware_event.await_args.kwargs
    assert event["action_taken"] == "logged_only"
    assert event["user_agent_octets"] == 600


@pytest.mark.parametrize("state", ["is_whitelisted", "is_exempt"])
async def test_an_exempt_or_whitelisted_request_skips_over_length(state: str) -> None:
    mw = _middleware(blocked_user_agents=SCAN)
    request = _request("a" * 600, **{state: True})

    assert await UserAgentCheck(mw).check(request) is None
    mw.event_bus.send_middleware_event.assert_not_awaited()


async def test_a_route_level_pattern_triggers_over_length_with_a_decorator_event() -> (
    None
):
    mw = _middleware()
    route = RouteConfig()
    route.blocked_user_agents = SCAN
    request = _request("a" * 600, route_config=route)

    with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock):
        with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock):
            response = await UserAgentCheck(mw).check(request)

    assert response is not None
    assert mw.event_bus.send_middleware_event.await_args is not None
    event = mw.event_bus.send_middleware_event.await_args.kwargs
    assert event["violation_type"] == "user_agent"
    assert event["user_agent_octets"] == 600


async def test_access_control_keeps_its_v440_precedence_with_over_length() -> None:
    config = SecurityConfig(enable_redis=False, blocked_user_agents=SCAN)
    route = RouteConfig()
    route.blocked_user_agents = ["^never$"]

    assert await is_user_agent_allowed("a" * 512, config) is True
    assert await is_user_agent_allowed("a" * 513, config) is False
    assert await check_user_agent_allowed("a" * 513, route, config) is False
    assert await check_user_agent_allowed("a" * 513, None, config) is False
    assert await check_user_agent_allowed("never", route, config) is False
    assert await check_user_agent_allowed("a" * 512, route, config) is True
    empty = SecurityConfig(enable_redis=False, blocked_user_agents=[])
    assert await is_user_agent_allowed("a" * 9000, empty) is True


async def test_two_user_agent_lines_are_measured_as_the_value_the_headers_present() -> (
    None
):
    first, second = "a" * 300, "b" * 300
    joined = f"{first}, {second}"
    mw = _middleware(blocked_user_agents=SCAN)

    with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock):
        with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock):
            joined_response = await UserAgentCheck(mw).check(_request(joined))
            first_response = await UserAgentCheck(mw).check(_request(first))

    assert len(joined.encode()) == 602
    assert joined_response is not None
    assert first_response is None


async def test_a_missing_user_agent_header_gives_the_v440_verdict_without_error() -> (
    None
):
    mw = _middleware(blocked_user_agents=SCAN)
    request = MockGuardRequest(headers={})
    request.state.is_whitelisted = False

    assert await UserAgentCheck(mw).check(request) is None
    strict = _middleware(blocked_user_agents=SCAN, block_empty_user_agent=True)
    with patch(f"{_IMPL}.log_activity", new_callable=AsyncMock):
        with patch(f"{_IMPL}.report_hostile_signal", new_callable=AsyncMock):
            assert await UserAgentCheck(strict).check(request) is not None
