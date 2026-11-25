import gc
import inspect
import ipaddress
import json
import logging
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Collection
from pathlib import Path
from types import BuiltinFunctionType, CodeType, FrameType, MethodDescriptorType
from typing import Any, NamedTuple, TypeAlias, cast
from unittest.mock import Mock

import pytest

from guard_core._utils.ip_extraction import _parsed_ip_or_none
from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.decorators.base import RouteConfig
from guard_core.exceptions import CloudRangesUnknownError
from guard_core.handlers import _cloud_range_scan
from guard_core.handlers import cloud_handler as cloud_handler_module
from guard_core.handlers._cloud_grace import _GRACE_CLOCKS, _GraceClock
from guard_core.handlers._cloud_provider_registry import _parsed_cloud_selectors
from guard_core.handlers._cloud_range_index import NetworkIndex
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import GuardRequest
from tests.bounded_threads import FastSwitchGate


async def _the_steady_state_path_of_v440(
    check: CloudProviderCheck, request: Mock
) -> None:
    """The lines of v4.4.0's ``CloudProviderCheck.check`` that a request with
    nothing to check runs, copied here as the bar of D-143."""
    if (
        getattr(request.state, "is_whitelisted", False)
        or getattr(request.state, "is_exempt", False) is True
    ):
        return None
    client_ip = getattr(request.state, "client_ip", None)
    route_config = getattr(request.state, "route_config", None)
    if not client_ip:
        return None
    if check.middleware.route_resolver.should_bypass_check("clouds", route_config):
        return None
    cloud_providers_to_check = (
        check.middleware.route_resolver.get_cloud_providers_to_check(route_config)
    )
    if not cloud_providers_to_check:
        return None
    return None


def _parse_cloud_selectors(
    selectors: Collection[str],
) -> tuple[set[str], dict[str, set[str]]]:
    """The parse of v4.4.0 and 441ad1fb: nothing kept between requests. The bars
    run it, so a memo in the engine's parse is a gain the bars do not share."""
    blocked: set[str] = set()
    carveouts: dict[str, set[str]] = {}
    for selector in selectors:
        provider, marker, region = selector.partition(":!")
        blocked.add(provider)
        if marker and region:
            carveouts.setdefault(provider, set()).add(region)
    return blocked, carveouts


TraceFunction: TypeAlias = Callable[[FrameType, str, Any], "TraceFunction | None"]


@pytest.mark.parametrize("bypassed", [True, False], ids=["bypassed", "no-providers"])
def test_a_request_with_nothing_to_check_costs_no_more_than_on_v440(
    bypassed: bool,
) -> None:
    ours, bar = _both_sides("nothing-to-check", {"bypassed": bypassed})

    assert ours.opcodes <= bar.opcodes


class _State:
    client_ip = "1.2.3.4"
    route_config = None
    is_whitelisted = False
    is_exempt = False


class _Request:
    state = _State()


class _Resolver:
    def __init__(self, providers: tuple[str, ...] = ("AWS",)) -> None:
        self.providers = list(providers)

    def should_bypass_check(self, name: str, route_config: object) -> bool:
        return False

    def get_cloud_providers_to_check(self, route_config: object) -> list[str]:
        return self.providers


class _HandlerOfV440(CloudManager):
    def is_cloud_ip(
        self,
        ip: str,
        providers: Collection[str] = (),
        config: "SecurityConfig | None" = None,
    ) -> bool:
        """v4.4.0's ``is_cloud_ip``: one pass over the networks of each provider."""
        ip_obj = ipaddress.ip_address(ip)
        blocked, carveouts = _parse_cloud_selectors(providers)
        for provider in blocked:
            if provider not in self.ip_ranges:
                continue
            if not self.ip_ranges[provider]:
                self._warn_empty_ranges(provider)
            allowed_regions = carveouts.get(provider)
            provider_regions = self.network_regions.get(provider, {})
            for network in self.ip_ranges[provider]:
                if ip_obj in network:
                    if allowed_regions and (
                        provider_regions.get(str(network)) in allowed_regions
                    ):
                        continue
                    return True
        return False


async def _the_hot_path_of_v440(check: CloudProviderCheck, request: _Request) -> None:
    """Blocking on, providers set, the client in no range: v4.4.0's lines."""
    if (
        getattr(request.state, "is_whitelisted", False)
        or getattr(request.state, "is_exempt", False) is True
    ):
        return None
    client_ip = getattr(request.state, "client_ip", None)
    route_config = getattr(request.state, "route_config", None)
    if not client_ip:
        return None
    if check.middleware.route_resolver.should_bypass_check("clouds", route_config):
        return None
    cloud_providers_to_check = (
        check.middleware.route_resolver.get_cloud_providers_to_check(route_config)
    )
    if not cloud_providers_to_check:
        return None
    if not check.cloud_handler.is_cloud_ip(client_ip, set(cloud_providers_to_check)):
        return None
    return None


def test_the_hot_path_with_real_objects_costs_no_more_than_on_v440() -> None:
    ours, bar = _both_sides("hot-path", {})

    assert ours.opcodes <= bar.opcodes


class _ClockOfTheCells:
    now = 1000.0
    reads = 0

    @classmethod
    def monotonic(cls) -> float:
        cls.reads += 1
        return cls.now


class _HandlerOf441(CloudManager):
    """The lines of 441ad1fb's handler that a request with no range for a blocked
    provider runs, copied here as the bar of D-341."""

    def is_cloud_ip(
        self,
        ip: str,
        providers: Collection[str] = (),
        config: "SecurityConfig | None" = None,
    ) -> bool:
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

    def providers_without_ranges(
        self, providers: Collection[str], config: "SecurityConfig | None" = None
    ) -> list[str]:
        blocked, _carveouts = _parse_cloud_selectors(providers)
        empty = sorted(name for name in blocked if not self.ip_ranges.get(name))
        if not empty:
            return []
        now = _ClockOfTheCells.monotonic()
        clock = _GRACE_CLOCKS.for_app(config)
        if clock.first_needed_at is None:
            clock.first_needed_at = now
        if now - clock.first_needed_at < self._FIRST_FETCH_GRACE_SECONDS:
            return []
        for name in empty:
            self._warn_ranges_still_unknown_of_441(name)
        return empty

    def _warn_ranges_still_unknown_of_441(self, provider: str) -> None:
        now = _ClockOfTheCells.monotonic()
        warned_at = self._empty_ranges_warned_at.get(provider)
        if (
            warned_at is not None
            and now - warned_at < self._EMPTY_RANGES_WARNING_COOLDOWN
        ):
            return
        self._empty_ranges_warned_at[provider] = now
        self.logger.warning("still unknown: %s", provider)


async def _the_check_of_441(
    check: CloudProviderCheck, request: "_ClientRequest | Mock"
) -> None:
    """441ad1fb's ``CloudProviderCheck.check`` for a request that is not blocked."""
    if (
        getattr(request.state, "is_whitelisted", False)
        or getattr(request.state, "is_exempt", False) is True
    ):
        return None
    client_ip = getattr(request.state, "client_ip", None)
    route_config = getattr(request.state, "route_config", None)
    if not client_ip:
        return None
    resolver = check.middleware.route_resolver
    if resolver.should_bypass_check("clouds", route_config):
        return None
    providers = resolver.get_cloud_providers_to_check(route_config)
    if not providers:
        return None
    unknown = check.cloud_handler.providers_without_ranges(set(providers), check.config)
    if unknown:
        raise CloudRangesUnknownError(unknown)
    if not check.cloud_handler.is_cloud_ip(client_ip, set(providers)):
        return None
    return None


class _ClientState:
    def __init__(self, client_ip: str) -> None:
        self.client_ip = client_ip
        self.route_config = None
        self.is_whitelisted = False
        self.is_exempt = False


class _ClientRequest:
    def __init__(self, client_ip: str) -> None:
        self.state = _ClientState(client_ip)


# (client IP, requests before the measured one as clock readings, ranges loaded)
_CELLS = {
    "B": ("not-an-ip", [], True),
    "C": ("not-an-ip", [], False),
    "D": ("not-an-ip", [1000.0], False),
    "E": ("1.2.3.4", [1000.0], False),
    "F": ("not-an-ip", [1000.0], False),
    "E2": ("1.2.3.4", [1000.0, 1031.0], False),
    "F2": ("not-an-ip", [1000.0, 1031.0], False),
    "M1": ("1.2.3.4", [], True),
    "M2": ("1.2.3.4", [1000.0, 1031.0], True),
    "M3": ("not-an-ip", [1000.0, 1031.0], True),
}
_MEASURED_AT = {
    "B": 1000.0,
    "C": 1000.0,
    "D": 1000.0,
    "E": 1031.0,
    "F": 1031.0,
    "E2": 1032.0,
    "F2": 1032.0,
    "M1": 1000.0,
    "M2": 1032.0,
    "M3": 1032.0,
}
# The first request past the grace writes the still-unknown warning that 441ad1fb
# silenced through the shared cooldown key, so its count carries the logger's frames.
_COST_CELLS = ["C", "D", "E2", "F2"]


def _a_request_of_the_harness(harness: str, client_ip: str) -> "_ClientRequest | Mock":
    if harness == "real":
        return _ClientRequest(client_ip)
    return Mock(
        state=Mock(
            client_ip=client_ip,
            is_whitelisted=False,
            is_exempt=False,
            route_config=None,
        )
    )


async def _a_cell_with_an_empty_provider(
    handler_type: type[CloudManager],
    cell: str,
    harness: str,
    providers: tuple[str, ...] = ("AWS",),
) -> tuple[CloudProviderCheck, "_ClientRequest | Mock"]:
    client_ip, earlier, loaded = _CELLS[cell]
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers=set(providers)
    )
    middleware = Mock()
    middleware.config = config
    if harness == "real":
        middleware.route_resolver = _Resolver(providers)
    else:
        # Assigned, not left to Mock's child: reading a child runs the Python
        # __getattr__ of unittest.mock, which production middleware never does.
        middleware.route_resolver = Mock()
        middleware.route_resolver.should_bypass_check.return_value = False
        middleware.route_resolver.get_cloud_providers_to_check.return_value = set(
            providers
        )
    check = CloudProviderCheck(middleware)
    handler = handler_type._fresh()
    handler.logger = logging.getLogger("pin.cloud_cells")
    handler.logger.propagate = False
    handler.logger.handlers[:] = [logging.NullHandler()]
    for name in providers:
        handler.ip_ranges[name] = set()
    handler.ip_ranges[providers[0]] = (
        {ipaddress.ip_network("10.0.0.0/8")} if loaded else set()
    )
    check.cloud_handler = handler
    request = _a_request_of_the_harness(harness, client_ip)
    for reading in earlier:
        _ClockOfTheCells.now = reading
        if handler_type is CloudManager:
            await _the_verdict_of_ours(check, request)
        else:
            await _the_verdict_of_441(check, request)
    # The registry of grace clocks drops its dead tables on whichever request fills
    # it (sampling.py PerApp.for_app, 475 opcodes), so the side that meets that
    # request pays for both: both sides start the measured request from a pruned one.
    _GRACE_CLOCKS._drop_dead_tables()
    _ClockOfTheCells.now = _MEASURED_AT[cell]
    return check, request


async def _the_verdict_of_ours(
    check: CloudProviderCheck, request: "_ClientRequest | Mock"
) -> str:
    try:
        await check.check(cast(GuardRequest, request))
    except CloudRangesUnknownError:
        return "raised"
    return "returned"


async def _the_verdict_of_441(
    check: CloudProviderCheck, request: "_ClientRequest | Mock"
) -> str:
    try:
        await _the_check_of_441(check, request)
    except CloudRangesUnknownError:
        return "raised"
    return "returned"


@pytest.mark.parametrize("harness", ["real", "mock"])
@pytest.mark.parametrize("cell", _COST_CELLS)
def test_a_request_with_a_provider_without_ranges_costs_no_more_than_on_441(
    cell: str, harness: str
) -> None:
    ours, bar = _both_sides("cell", {"cell": cell, "harness": harness})

    assert ours.opcodes <= bar.opcodes


@pytest.mark.parametrize("cell", sorted(_CELLS))
async def test_a_request_reads_the_grace_clock_at_most_once(
    cell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cloud_handler_module, "time", _ClockOfTheCells)
    check, request = await _a_cell_with_an_empty_provider(CloudManager, cell, "real")
    _ClockOfTheCells.reads = 0
    try:
        await check.check(cast(GuardRequest, request))
    except CloudRangesUnknownError:
        pass

    assert _ClockOfTheCells.reads <= 1


class _MovesOf441:
    count = 0


class _CheckOf441:
    """441ad1fb's ``CloudProviderCheck.check`` and its helper for a request that is
    not blocked, line for line with its move check, so the bar of a cold cell is what
    441ad1fb ran and not a shorter copy."""

    def __init__(self, check: CloudProviderCheck) -> None:
        self.middleware = check.middleware
        self.cloud_handler = check.cloud_handler
        self.config = check.config
        self._moves = _MovesOf441()
        self._cloud_moves = 0

    def _follow_its_app_to_another_cloud_manager(self) -> None:
        raise AssertionError("no app moves in these cells")

    async def check(self, request: GuardRequest) -> None:
        if self._cloud_moves != self._moves.count:
            self._follow_its_app_to_another_cloud_manager()
        if (
            getattr(request.state, "is_whitelisted", False)
            or getattr(request.state, "is_exempt", False) is True
        ):
            return None
        client_ip = getattr(request.state, "client_ip", None)
        route_config = getattr(request.state, "route_config", None)
        if not client_ip:
            return None
        cloud_providers_to_check = self._providers_the_client_is_in(
            client_ip, route_config
        )
        if not cloud_providers_to_check:
            return None
        # where 441ad1fb goes on to block: the cells that match stop here, as ours do
        self.cloud_handler.get_cloud_provider_details(
            client_ip, set(cloud_providers_to_check)
        )
        return None

    def _providers_the_client_is_in(
        self, client_ip: str, route_config: RouteConfig | None
    ) -> list[str]:
        resolver = self.middleware.route_resolver
        if resolver.should_bypass_check("clouds", route_config):
            return []
        providers = resolver.get_cloud_providers_to_check(route_config)
        if not providers:
            return []
        unknown = self.cloud_handler.providers_without_ranges(
            set(providers), self.config
        )
        if unknown:
            raise CloudRangesUnknownError(unknown)
        if self.cloud_handler.is_cloud_ip(client_ip, set(providers)):
            return list(providers)
        return []


async def _the_verdict_of_the_check_of_441(
    check: _CheckOf441, request: "_ClientRequest | Mock"
) -> str:
    """``_the_verdict_of_ours`` around 441ad1fb's check, so both sides pay the same
    wrapper."""
    try:
        await check.check(cast(GuardRequest, request))
    except CloudRangesUnknownError:
        return "raised"
    return "returned"


# The engine keeps the parse of a selector set, so the warm cells above do not show
# what the first request of a process pays; these clear it before the request and
# measure against 441ad1fb's check line for line.
@pytest.mark.parametrize("harness", ["real", "mock"])
@pytest.mark.parametrize("cell", ["B", "C"])
def test_a_malformed_ip_before_any_selector_is_kept_costs_no_more_than_on_441(
    cell: str, harness: str
) -> None:
    ours, bar = _both_sides(
        "cell-of-441-check",
        {"cell": cell, "harness": harness, "providers": ["AWS"]},
        "cleared",
    )

    assert ours.opcodes <= bar.opcodes


# sys.monitoring.OPTIMIZER_ID: the debugger, coverage and profiler ids stay free.
_OPCODE_TOOL = 5
# What setprofile reports as a c_call: a builtin function or method, or a method
# descriptor.
_C_CALLABLES = (BuiltinFunctionType, MethodDescriptorType)


def _cost_of(call: Callable[[], object]) -> tuple[int, int]:
    """Opcodes and C calls of one call, the two counts of D-341.

    From 3.12 CPython runs settrace and setprofile on sys.monitoring, and a code
    object that an earlier count or a trace hook instrumented with another set of
    events is later counted short, down to 0 opcodes while its calls still show: a
    count of 344 became 238 and, under setprofile, 1446 became 1378
    (round12/probe_state.py, probe_codeobj.py). Both counts are therefore events of
    one monitoring tool of this count's own, INSTRUCTION for opcodes and CALL of a
    builtin for C calls; settrace and setprofile stay for
    the interpreters without sys.monitoring."""
    opcodes = [0]
    c_calls = [0]
    own = _cost_of.__code__
    monitoring = getattr(sys, "monitoring", None)

    def on_instruction(code: CodeType, offset: int) -> None:
        if code is not own:
            opcodes[0] += 1

    def on_call(*event: object) -> None:
        if event[0] is not own and isinstance(event[2], _C_CALLABLES):
            c_calls[0] += 1

    def trace(frame: FrameType, event: str, arg: object) -> TraceFunction | None:
        frame.f_trace_opcodes = True
        if event == "opcode":
            opcodes[0] += 1
        return trace

    def profile(frame: FrameType, event: str, arg: object) -> None:
        if event == "c_call":
            c_calls[0] += 1

    gc.collect()
    collecting = gc.isenabled()
    gc.disable()
    previous_trace = sys.gettrace()
    previous_profile = sys.getprofile()
    if monitoring:
        monitoring.use_tool_id(_OPCODE_TOOL, "cost-pin")
        events = monitoring.events
        monitoring.register_callback(_OPCODE_TOOL, events.INSTRUCTION, on_instruction)
        monitoring.register_callback(_OPCODE_TOOL, events.CALL, on_call)
        monitoring.set_events(_OPCODE_TOOL, events.INSTRUCTION | events.CALL)
    else:
        sys.settrace(trace)
        sys.setprofile(profile)
    try:
        outcome = call()
        if inspect.iscoroutine(outcome):
            outcome.send(None)
    except StopIteration:
        pass
    finally:
        if monitoring:
            monitoring.set_events(_OPCODE_TOOL, 0)
            monitoring.register_callback(_OPCODE_TOOL, monitoring.events.CALL, None)
            monitoring.register_callback(
                _OPCODE_TOOL, monitoring.events.INSTRUCTION, None
            )
            monitoring.free_tool_id(_OPCODE_TOOL)
        else:
            sys.setprofile(previous_profile)
            sys.settrace(previous_trace)
        if collecting:
            gc.enable()
    return opcodes[0], c_calls[0]


def _drive(outcome: object) -> object:
    """The value of a step of the async tree, run to its end (none of these steps
    suspends), or of the sync tree, which already has it."""
    if not inspect.iscoroutine(outcome):
        return outcome
    try:
        outcome.send(None)
    except StopIteration as done:
        return done.value
    raise AssertionError("a step of a cost cell suspended")


def _recording(thunk: Callable[[], Any], outcomes: list[str]) -> Callable[[], None]:
    def run() -> None:
        outcomes.append(repr(_drive(thunk())))

    return run


async def _prepare_nothing_to_check(side: str, bypassed: bool) -> Callable[[], Any]:
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers={"AWS"}
    )
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver = Mock()
    middleware.route_resolver.should_bypass_check.return_value = bypassed
    middleware.route_resolver.get_cloud_providers_to_check.return_value = set()
    request = Mock()
    request.state = Mock()
    request.state.client_ip = "1.2.3.4"
    request.state.route_config = None
    request.state.is_whitelisted = False
    request.state.is_exempt = False
    check = CloudProviderCheck(middleware)
    if side == "ours":
        return lambda: check.check(request)
    return lambda: _the_steady_state_path_of_v440(check, request)


async def _prepare_hot_path(side: str) -> Callable[[], Any]:
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers={"AWS"}
    )
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver = _Resolver()
    check = CloudProviderCheck(middleware)
    handler_type = CloudManager if side == "ours" else _HandlerOfV440
    check.cloud_handler = handler_type._fresh()
    check.cloud_handler.ip_ranges["AWS"] = {ipaddress.ip_network("10.0.0.0/8")}
    request = _Request()
    if side == "ours":
        return lambda: check.check(cast(GuardRequest, request))
    return lambda: _the_hot_path_of_v440(check, request)


async def _prepare_cell(side: str, cell: str, harness: str) -> Callable[[], Any]:
    handler_type = CloudManager if side == "ours" else _HandlerOf441
    check, request = await _a_cell_with_an_empty_provider(handler_type, cell, harness)
    if side == "ours":
        return lambda: _the_verdict_of_ours(check, request)
    return lambda: _the_verdict_of_441(check, request)


async def _prepare_cell_of_441_check(
    side: str, cell: str, harness: str, providers: list[str]
) -> Callable[[], Any]:
    handler_type = CloudManager if side == "ours" else _HandlerOf441
    check, request = await _a_cell_with_an_empty_provider(
        handler_type, cell, harness, tuple(providers)
    )
    if side == "ours":
        return lambda: _the_verdict_of_ours(check, request)
    check_of_441 = _CheckOf441(check)
    return lambda: _the_verdict_of_the_check_of_441(check_of_441, request)


async def _prepare_match(side: str, client_ip: str) -> Callable[[], Any]:
    selectors = {"Nimbus:!R1", "GCP"}
    handler = (CloudManager if side == "ours" else _HandlerOf441)._fresh()
    handler.ip_ranges["GCP"] = {
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("2001:db8::/32"),
    }
    return lambda: handler.is_cloud_ip(client_ip, selectors)


def _a_check_that_stops_where_the_block_goes_on(
    side: str, handler: CloudManager, selectors: tuple[str, ...], client_ip: str
) -> Callable[[], Any]:
    pytest.MonkeyPatch().setattr(
        handler, "get_cloud_provider_details", _stop_where_the_block_goes_on
    )
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers=set(selectors)
    )
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver = _Resolver(selectors)
    check = CloudProviderCheck(middleware)
    check.cloud_handler = handler
    measured = check if side == "ours" else _CheckOf441(check)
    request = _ClientRequest(client_ip)
    return lambda: _outcome_of(measured, request)


async def _prepare_match_check(side: str, client_ip: str) -> Callable[[], Any]:
    handler = (CloudManager if side == "ours" else _HandlerOf441)._fresh()
    handler.ip_ranges["GCP"] = {
        ipaddress.ip_network("10.0.0.0/8"),
        ipaddress.ip_network("2001:db8::/32"),
    }
    handler.ip_ranges["Azure"] = {ipaddress.ip_network("192.0.2.0/24")}
    handler.network_regions["Azure"] = {"192.0.2.0/24": "R1"}
    return _a_check_that_stops_where_the_block_goes_on(
        side, handler, ("Azure:!R1", "GCP"), client_ip
    )


async def _prepare_overlap(side: str, client_ip: str, count: int) -> Callable[[], Any]:
    small = [
        ipaddress.ip_network("10.1.0.0/16"),
        ipaddress.ip_network("2001:db8:1::/48"),
    ]
    large = [ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("2001:db8::/32")]
    fillers = {
        ipaddress.ip_network(f"{i}.0.0.0/8") for i in range(100, 100 + count - 4)
    }
    v6 = ":" in client_ip
    handler = (CloudManager if side == "ours" else _HandlerOf441)._fresh()
    handler.ip_ranges["AWS"] = (
        {small[v6], large[v6]} if count == 2 else {*small, *large, *fillers}
    )
    handler.network_regions["AWS"] = {str(network): "R1" for network in small}
    return _a_check_that_stops_where_the_block_goes_on(
        side, handler, ("AWS:!R1",), client_ip
    )


async def _prepare_memo_miss(side: str, selectors: list[str]) -> Callable[[], Any]:
    frozen, plain = frozenset(selectors), set(selectors)
    if side == "ours":
        return lambda: _parsed_cloud_selectors(frozen)
    return lambda: _parse_cloud_selectors(plain)


# measure -> (how a cell is built, whether the measured call gets a fresh build).
# A cell with earlier requests and a clock keeps state a call changes (the grace,
# the warning cooldown), so its warm-up runs on one build and the measured request
# on another; the others are measured on the object the warm-up ran on.
_PREPARED: dict[str, tuple[Callable[..., Any], bool]] = {
    "nothing-to-check": (_prepare_nothing_to_check, False),
    "hot-path": (_prepare_hot_path, False),
    "cell": (_prepare_cell, True),
    "cell-of-441-check": (_prepare_cell_of_441_check, True),
    "match": (_prepare_match, False),
    "match-check": (_prepare_match_check, False),
    "overlap": (_prepare_overlap, False),
    "memo-miss": (_prepare_memo_miss, False),
}


def _the_tracers_in_this_process() -> dict[str, object]:
    """What could count or distort a count in this process: coverage, a trace or
    profile function, and any sys.monitoring tool id in use (3.12+)."""
    monitoring = getattr(sys, "monitoring", None)
    return {
        "coverage_loaded": "coverage" in sys.modules,
        "trace": repr(sys.gettrace()) if sys.gettrace() else None,
        "profile": repr(sys.getprofile()) if sys.getprofile() else None,
        "tools_in_use": [
            tool
            for tool in range(6)
            if monitoring and monitoring.get_tool(tool) is not None
        ],
    }


class _FixedWallClock:
    """``LogRecord.__init__`` branches on the millisecond of the wall clock (166 or 176
    opcodes on 3.15, 2 rounds in 3000), so a logged line would move a count by 10 with
    the time it was made at; the child logs at one fixed instant."""

    @staticmethod
    def time_ns() -> int:
        return 1_700_000_000_500_000_000

    @staticmethod
    def time() -> float:
        return 1_700_000_000.5


def _measure_in_this_process(description_json: str) -> None:
    """The entry of a measuring child: build the cell from its description, count a
    warm-up call, apply the mode, count the measured call, print both counts, the
    outcomes and what could have distorted them."""
    description = json.loads(description_json)
    pytest.MonkeyPatch().setattr(cloud_handler_module, "time", _ClockOfTheCells)
    pytest.MonkeyPatch().setattr(logging, "time", _FixedWallClock)
    prepare, rebuild = _PREPARED[description["measure"]]
    side, args, mode = description["side"], description["args"], description["mode"]
    outcomes: list[str] = []
    thunk = cast(Callable[[], Any], _drive(prepare(side, **args)))
    reports = [_the_tracers_in_this_process()]
    warmup = _cost_of(_recording(thunk, outcomes))
    if rebuild:
        thunk = cast(Callable[[], Any], _drive(prepare(side, **args)))
    if mode == "cleared":
        _parsed_cloud_selectors.cache_clear()
    if mode == "ip-missed":
        _parsed_ip_or_none.cache_clear()
    reports.append(_the_tracers_in_this_process())
    measured = _cost_of(_recording(thunk, outcomes))
    counter = (
        f"sys.monitoring tool {_OPCODE_TOOL}"
        if getattr(sys, "monitoring", None)
        else "settrace and setprofile"
    )
    print(
        json.dumps(
            {
                "reports": reports,
                "counter": counter,
                "warmup": warmup,
                "measured": measured,
                "outcomes": outcomes,
                "module": cloud_handler_module.__file__,
            }
        )
    )


_CHILD_ENTRY = (
    "import importlib, sys;"
    "importlib.import_module(sys.argv[1])._measure_in_this_process(sys.argv[2])"
)
_A_PROCESS_NOTHING_TRACES: dict[str, object] = {
    "coverage_loaded": False,
    "trace": None,
    "profile": None,
    "tools_in_use": [],
}


class _Side(NamedTuple):
    opcodes: int
    c_calls: int
    outcomes: list[str]


def _run_the_children(descriptions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One fresh interpreter per measurement, started together: with no coverage (the
    .pth that starts it reads COVERAGE_PROCESS_START and COV_CORE_*), no trace and no
    other monitoring tool, a count does not move with the order the tests ran in,
    with coverage, or with what ran before in the pytest process."""
    root = Path(str(sys.modules[__name__.partition(".")[0]].__file__)).parent.parent
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("COVERAGE_", "COV_CORE_"))
    }
    environment.update(PYTHONHASHSEED="0", PYTHONDONTWRITEBYTECODE="1")
    children = [
        subprocess.Popen(
            [sys.executable, "-B", "-c", _CHILD_ENTRY, __name__, json.dumps(each)],
            cwd=root,
            env=environment,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for each in descriptions
    ]
    payloads = []
    for child in children:
        out, err = child.communicate(timeout=300)
        assert child.returncode == 0, err
        payloads.append(json.loads(out))
    return payloads


def _the_same_either_way(side: str, first: object, second: object) -> None:
    """Every pin measures each side in two fresh processes: a side whose count or
    outcome moves between them fails here by name, before the sides are compared."""
    assert first == second, (
        f"{side} costs {first} in one process and {second} in another"
    )


def _side_of(payload: dict[str, Any]) -> _Side:
    assert payload["reports"] == [_A_PROCESS_NOTHING_TRACES] * 2, payload["reports"]
    opcodes, c_calls = payload["measured"]
    return _Side(opcodes, c_calls, payload["outcomes"])


def _both_sides(
    measure: str, args: dict[str, Any], mode: str = "warm"
) -> tuple[_Side, _Side]:
    """The head side and the bar of a cell, each counted in two fresh processes."""
    descriptions = [
        {"measure": measure, "side": side, "args": args, "mode": mode}
        for side in ("ours", "bar", "bar", "ours")
    ]
    ours, bar, bar_second, ours_second = map(_side_of, _run_the_children(descriptions))
    _the_same_either_way("head", ours, ours_second)
    _the_same_either_way("bar", bar, bar_second)
    return ours, bar


_MIXED = ("AWS", "GCP")


@pytest.mark.parametrize("mode", ["warm", "cleared", "ip-missed"])
@pytest.mark.parametrize("harness", ["real", "mock"])
@pytest.mark.parametrize("cell", ["M1", "M2", "M3"])
def test_a_mixed_configuration_costs_no_more_than_the_check_of_441(
    cell: str, harness: str, mode: str
) -> None:
    """The measured request of a mixed cell (AWS with ranges, GCP without) on each
    side, from a state named by the mode: the selector memo warm, cleared just before
    the request, or warm with the parsed-IP cache cleared just before it."""
    ours, bar = _both_sides(
        "cell-of-441-check",
        {"cell": cell, "harness": harness, "providers": list(_MIXED)},
        mode,
    )

    assert ours.opcodes <= bar.opcodes
    assert ours.c_calls <= bar.c_calls


class _Recorded(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(record.getMessage())


async def test_inside_the_grace_a_match_warns_of_no_provider_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(cloud_handler_module, "time", _ClockOfTheCells)
    _ClockOfTheCells.now = 1000.0
    first, after = list(_parsed_cloud_selectors(frozenset(_MIXED))[0])
    handler = CloudManager._fresh()
    recorded = _Recorded()
    handler.logger = logging.getLogger("pin.cloud_match_scan")
    handler.logger.propagate = False
    handler.logger.handlers[:] = [recorded]
    handler.ip_ranges[first] = {ipaddress.ip_network("10.0.0.0/8")}
    handler.ip_ranges[after] = set()

    assert handler.is_cloud_ip("10.1.2.3", set(_MIXED)) is True

    assert [line for line in recorded.lines if "not populated" in line] == []


@pytest.mark.parametrize("mode", ["warm", "ip-missed"])
@pytest.mark.parametrize("client_ip", ["2001:db8::1", "10.1.2.3"])
def test_a_match_on_a_provider_without_a_carve_out_costs_no_more_than_441(
    client_ip: str, mode: str
) -> None:
    """A blocked provider carves a region out, GCP does not and holds the client
    (the other has no ranges, so the order the providers are met in changes nothing):
    a network of GCP is never turned into text, so an IPv6 client costs what
    441ad1fb's lines cost, with the parsed-IP cache warm or missed."""
    ours, bar = _both_sides("match", {"client_ip": client_ip}, mode)

    assert ours.opcodes <= bar.opcodes
    assert ours.c_calls <= bar.c_calls


class _StoppedWhereTheBlockGoesOn(Exception):
    pass


def _stop_where_the_block_goes_on(*args: object, **kwargs: object) -> None:
    raise _StoppedWhereTheBlockGoesOn


async def _outcome_of(
    check: "CloudProviderCheck | _CheckOf441", request: "_ClientRequest"
) -> str:
    try:
        await check.check(cast(GuardRequest, request))
    except _StoppedWhereTheBlockGoesOn:
        return "blocked"
    return "returned"


@pytest.mark.parametrize("mode", ["warm", "ip-missed"])
@pytest.mark.parametrize("client_ip", ["2001:db8::1", "10.1.2.3"])
def test_a_match_without_a_carve_out_costs_no_more_than_the_check_of_441(
    client_ip: str, mode: str
) -> None:
    """The check level of the pin above: both blocked providers hold ranges, Azure
    carves R1 out and does not hold the client, GCP holds it. Both checks stop where
    the block goes on with the same verdict, and ours costs no more, with the
    parsed-IP cache warm or missed."""
    ours, bar = _both_sides("match-check", {"client_ip": client_ip}, mode)

    assert ours.outcomes == bar.outcomes == [repr("blocked")] * 2
    assert ours.opcodes <= bar.opcodes
    assert ours.c_calls <= bar.c_calls


@pytest.mark.parametrize("mode", ["warm", "ip-missed"])
@pytest.mark.parametrize("count", [2, 3, 7, 8, 9, 20, 27, 28])
@pytest.mark.parametrize(
    "client_ip", ["10.1.2.3", "10.2.0.1", "2001:db8:1::5", "2001:db8:2::1", "8.8.8.8"]
)
def test_overlapping_networks_of_a_carved_provider_cost_no_more_than_441(
    client_ip: str, count: int, mode: str
) -> None:
    """One provider carves R1 out: a small network of R1 sits inside a larger one
    that is not carved, in IPv4 and in IPv6, with 2, 3, 7, 8, 9, 20, 27 or 28
    networks in all (head scans up to 2 and looks the rest up in the index, as
    441ad1fb always did). The check of 441ad1fb and ours reach the same verdict, and
    ours costs no more, with the parsed-IP cache warm or missed."""
    ours, bar = _both_sides("overlap", {"client_ip": client_ip, "count": count}, mode)

    assert ours.outcomes == bar.outcomes
    assert ours.opcodes <= bar.opcodes
    assert ours.c_calls <= bar.c_calls


_RACE_SELECTORS: list[set[str]] = [
    {"AWS"},
    {"GCP"},
    {"AWS:!us-east-1", "GCP"},
    {"GCP:!eu"},
    {"AWS", "GCP"},
    {"AWS", "Nimbus"},
]


_RACE_CHECKERS = 4
_RACE_ITERATIONS = 500
_RACE_ITERATIONS_IN_THE_CALLERS = 100
_RACE_ITERATIONS_AGAINST_A_REFRESH = 100
_RACE_IPS = ["10.1.2.3", "192.0.2.9", "1.2.3.4", "not-an-ip"]


def _yield_at_each_opcode(
    frame: FrameType, event: str, arg: object
) -> TraceFunction | None:
    frame.f_trace_opcodes = True
    if event == "opcode":
        time.sleep(0)
    return _yield_at_each_opcode


def _file_of(owner: object) -> str:
    return str(sys.modules[owner.__module__].__file__)


_THE_MEMO_FILE = _file_of(_parsed_cloud_selectors)
_THE_FILES_THAT_READ_THE_MEMO = frozenset(
    {_THE_MEMO_FILE}
    | {
        _file_of(reader)
        for reader in (CloudManager.is_cloud_ip, CloudManager._holds_a_network_of)
    }
)
# The check, the grace clock it reads and the index a lookup builds or reuses.
_THE_FILES_OF_THE_WHOLE_CHECK = _THE_FILES_THAT_READ_THE_MEMO | {
    _file_of(owner) for owner in (CloudProviderCheck, _GraceClock, NetworkIndex)
}


def _yield_between_the_opcodes_in(files: frozenset[str]) -> TraceFunction:
    """The checkers' trace hook: CPython switches threads only at calls and
    backward jumps, so a memo that reads twice, ``if key in memo: return
    memo[key]``, is never split by a switch and a race against it cannot be seen.
    Letting go of the GIL after each opcode run inside ``files`` gives the clearer
    a turn at every point where a real race could land."""

    def hook(frame: FrameType, event: str, arg: object) -> TraceFunction | None:
        if frame.f_code.co_filename not in files:
            return None
        return _yield_at_each_opcode(frame, event, arg)

    return hook


def _race_a_disturbance_against_the_checks(
    files: frozenset[str],
    iterations: int,
    disturb_once: Callable[[], None],
    check_once: Callable[[int], list[str]],
) -> tuple[int, list[str]]:
    """Several checkers and one disturber park on one gate that sets the
    shortest switch interval once all are parked. Returns the disturbances that
    landed while the checkers ran and every problem seen: what ``check_once``
    reports, an exception in any thread, a checker that stopped short, a thread
    left alive."""
    problems: list[str] = []
    done = [0] * _RACE_CHECKERS
    landed = [0]
    stop = threading.Event()
    installing = threading.Lock()
    gate = FastSwitchGate(_RACE_CHECKERS + 1)

    def disturb_in_a_loop() -> None:
        try:
            gate.wait()
            while not stop.is_set():
                disturb_once()
                landed[0] += 1
        except BaseException as error:
            problems.append(f"disturber: {error!r}")

    def check_in_a_loop(index: int) -> None:
        try:
            gate.wait()
            # One thread at a time: two threads installing a trace function together
            # fail with "Cannot install a trace function while another trace function
            # is being installed", and the others then wait on the barrier for good.
            # threading.settrace installs the same way as each thread starts.
            with installing:
                sys.settrace(_yield_between_the_opcodes_in(files))
            for n in range(iterations):
                problems.extend(check_once(n))
                done[index] += 1
        except BaseException as error:
            problems.append(f"checker {index}: {error!r}")
        finally:
            sys.settrace(None)

    hook = threading.excepthook
    threading.excepthook = lambda args: problems.append(f"hook: {args.exc_value!r}")
    try:
        disturber = threading.Thread(target=disturb_in_a_loop)
        checkers = [
            threading.Thread(target=check_in_a_loop, args=(index,))
            for index in range(_RACE_CHECKERS)
        ]
        for thread in (disturber, *checkers):
            thread.start()
        for thread in checkers:
            thread.join(timeout=60)
            assert not thread.is_alive(), thread.name
        stopped_at = landed[0]
        stop.set()
        disturber.join(timeout=60)
        assert not disturber.is_alive(), disturber.name
    finally:
        gate.restore()
        threading.excepthook = hook
    gate.assert_in_effect(_RACE_CHECKERS + 1)
    problems.extend(
        f"checker {index} did {count} of {iterations}"
        for index, count in enumerate(done)
        if count != iterations
    )
    problems.extend(
        f"{thread.name} is alive"
        for thread in (disturber, *checkers)
        if thread.is_alive()
    )
    return stopped_at, problems


def _a_check_on(
    handler: CloudManager, config: SecurityConfig, selectors: Collection[str]
) -> CloudProviderCheck:
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver = _Resolver(tuple(selectors))
    check = CloudProviderCheck(middleware)
    check.cloud_handler = handler
    pytest.MonkeyPatch().setattr(
        handler, "get_cloud_provider_details", _stop_where_the_block_goes_on
    )
    return check


def _race_the_memo_clear_against_the_checks(
    files: frozenset[str], iterations: int, through_the_check: bool
) -> tuple[int, list[str]]:
    """The disturber clears the selector memo while the checkers parse, look up and,
    through the check, read the grace clock; every answer must equal the
    single-threaded one."""
    handler = CloudManager._fresh()
    handler.ip_ranges["AWS"] = {ipaddress.ip_network("10.0.0.0/8")}
    handler.ip_ranges["GCP"] = {ipaddress.ip_network("192.0.2.0/24")}
    handler.network_regions["AWS"] = {"10.0.0.0/8": "us-east-1"}
    handler.network_regions["GCP"] = {"192.0.2.0/24": "eu"}
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers={"AWS"}
    )
    checks = [_a_check_on(handler, config, selectors) for selectors in _RACE_SELECTORS]
    alone = {
        (n, ip): handler.is_cloud_ip(ip, selectors)
        for n, selectors in enumerate(_RACE_SELECTORS)
        for ip in _RACE_IPS
    }
    alone_through_the_check = {
        (n, ip): _drive(_outcome_of(checks[n], _ClientRequest(ip)))
        for n in range(len(_RACE_SELECTORS))
        for ip in _RACE_IPS
    }
    frozen = [frozenset(selectors) for selectors in _RACE_SELECTORS]
    parsed_alone = [_parsed_cloud_selectors(selectors) for selectors in frozen]

    def check_once(n: int) -> list[str]:
        which, ip = n % len(_RACE_SELECTORS), _RACE_IPS[n % len(_RACE_IPS)]
        problems = []
        if _parsed_cloud_selectors(frozen[which]) != parsed_alone[which]:
            problems.append(f"parse {which}")
        verdict = handler.is_cloud_ip(ip, _RACE_SELECTORS[which])
        if verdict != alone[(which, ip)]:
            problems.append(f"verdict {which} {ip} {verdict}")
        if through_the_check:
            outcome = _drive(_outcome_of(checks[which], _ClientRequest(ip)))
            if outcome != alone_through_the_check[(which, ip)]:
                problems.append(f"check {which} {ip} {outcome}")
        return problems

    return _race_a_disturbance_against_the_checks(
        files, iterations, _parsed_cloud_selectors.cache_clear, check_once
    )


def _race_a_refresh_against_the_checks(
    files: frozenset[str], iterations: int
) -> tuple[int, list[str]]:
    """The disturber replaces ``ip_ranges["AWS"]`` the way a refresh does, with
    another set of more than 2 networks (so ``_index_of`` builds an index and
    ``_range_indexes`` keeps it). Both sets hold each checked address in a different
    network, so a lookup through a stale index or a half-read set shows as a verdict
    that differs from the single-threaded one."""
    first = {
        ipaddress.ip_network(text)
        for text in ("10.0.0.0/8", "172.16.0.0/12", "100.0.0.0/8", "101.0.0.0/8")
    }
    second = {
        ipaddress.ip_network(text)
        for text in ("10.1.0.0/16", "172.16.0.0/16", "102.0.0.0/8", "103.0.0.0/8")
    }
    handler = CloudManager._fresh()
    config = SecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers={"AWS"}
    )
    check = _a_check_on(handler, config, ("AWS",))
    ips = ["10.1.2.3", "172.16.0.1", "1.2.3.4"]
    expected = [True, True, False]
    for ranges in (first, second):
        handler.ip_ranges["AWS"] = ranges
        assert [handler.is_cloud_ip(ip, {"AWS"}) for ip in ips] == expected
    swaps = [first, second]
    swapped = [0]

    def refresh_once() -> None:
        swapped[0] += 1
        handler.ip_ranges["AWS"] = swaps[swapped[0] % 2]

    def check_once(n: int) -> list[str]:
        which = n % len(ips)
        problems = []
        verdict = handler.is_cloud_ip(ips[which], {"AWS"})
        if verdict != expected[which]:
            problems.append(f"verdict {ips[which]} {verdict}")
        outcome = _drive(_outcome_of(check, _ClientRequest(ips[which])))
        if outcome != ("blocked" if expected[which] else "returned"):
            problems.append(f"check {ips[which]} {outcome}")
        return problems

    return _race_a_disturbance_against_the_checks(
        files, iterations, refresh_once, check_once
    )


async def test_a_memo_clear_racing_the_checks_changes_no_verdict() -> None:
    memo_only = frozenset({_THE_MEMO_FILE})
    in_the_memo = _THE_FILES_THAT_READ_THE_MEMO
    landed, problems = _race_the_memo_clear_against_the_checks(
        memo_only, _RACE_ITERATIONS, False
    )
    landed_in_callers, problems_in_callers = _race_the_memo_clear_against_the_checks(
        in_the_memo, _RACE_ITERATIONS_IN_THE_CALLERS, False
    )
    landed_in_the_check, problems_in_the_check = (
        _race_the_memo_clear_against_the_checks(
            _THE_FILES_OF_THE_WHOLE_CHECK, _RACE_ITERATIONS_IN_THE_CALLERS, True
        )
    )

    assert problems == []
    assert problems_in_callers == []
    assert problems_in_the_check == []
    assert landed > 0
    assert landed_in_callers > 0
    assert landed_in_the_check > 0
    for selectors in _RACE_SELECTORS:
        blocked, carved, carving = _parsed_cloud_selectors(frozenset(selectors))
        assert isinstance(blocked, frozenset)
        assert isinstance(carved, frozenset)
        assert isinstance(carving, frozenset)
        single_blocked, single_carveouts = _parse_cloud_selectors(selectors)
        assert blocked == single_blocked
        assert carving == set(single_carveouts)
        assert carved == {
            f"{provider}:!{region}"
            for provider, regions in single_carveouts.items()
            for region in regions
        }


async def test_a_cloud_refresh_racing_the_checks_changes_no_verdict() -> None:
    swaps, problems = _race_a_refresh_against_the_checks(
        _THE_FILES_OF_THE_WHOLE_CHECK, _RACE_ITERATIONS_AGAINST_A_REFRESH
    )

    assert problems == []
    assert swaps > 0


_MISS_SETS = [
    ["AWS"],
    ["AWS", "GCP"],
    ["AWS", "GCP", "Azure"],
    ["AWS:!us-east-1"],
    ["AWS:!us-east-1", "GCP"],
    ["AWS:!us-east-1", "GCP:!eu"],
    ["AWS:!a", "AWS:!b", "GCP"],
    ["AWS", "GCP", "Azure", "DigitalOcean", "Linode", "Vultr"],
]


@pytest.mark.parametrize("selectors", _MISS_SETS, ids="+".join)
def test_a_selector_memo_miss_costs_no_more_than_the_parse_of_441(
    selectors: list[str],
) -> None:
    ours, bar = _both_sides("memo-miss", {"selectors": selectors}, "cleared")

    assert ours.opcodes <= bar.opcodes
    assert ours.c_calls <= bar.c_calls


async def test_the_selector_memo_evicts_past_256_sets_and_no_verdict_changes() -> None:
    handler = CloudManager._fresh()
    handler.ip_ranges["AWS"] = {ipaddress.ip_network("10.0.0.0/8")}
    handler.network_regions["AWS"] = {"10.0.0.0/8": "us-east-1"}
    sets = [{f"Nimbus{n}", "AWS:!us-east-1" if n % 2 else "AWS"} for n in range(300)]

    def parts_and_verdict(selectors: set[str]) -> tuple[object, bool]:
        return (
            _parsed_cloud_selectors(frozenset(selectors)),
            handler.is_cloud_ip("10.1.2.3", selectors),
        )

    _parsed_cloud_selectors.cache_clear()
    first = [parts_and_verdict(selectors) for selectors in sets]
    filled = _parsed_cloud_selectors.cache_info()
    _parsed_cloud_selectors(frozenset(sets[-1]))
    after_the_newest = _parsed_cloud_selectors.cache_info()
    _parsed_cloud_selectors(frozenset(sets[0]))
    after_the_oldest = _parsed_cloud_selectors.cache_info()
    again = [parts_and_verdict(selectors) for selectors in sets]

    assert (filled.maxsize, filled.currsize) == (256, 256)
    assert filled.misses == 300
    assert after_the_newest.hits == filled.hits + 1
    assert after_the_oldest.misses == filled.misses + 1
    assert again == first
    assert {verdict for _, verdict in first} == {True, False}


@pytest.mark.parametrize("count", [2, 8, 28])
@pytest.mark.parametrize("family", ["IPv4", "IPv6"])
def test_a_network_of_a_region_that_is_not_carved_still_blocks(
    count: int, family: str
) -> None:
    """R1 is carved out of AWS. A network of R2, or of no region, that holds the
    client still blocks it, as on 441ad1fb, with 2 networks (scanned), 8 and 28
    (indexed): one region carved never frees the others of its provider."""
    texts = (
        ("2001:db8:1::/48", "2001:db8:2::/48", "2001:db8:3::/48")
        if family == "IPv6"
        else ("10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16")
    )
    clients = (
        ["2001:db8:1::5", "2001:db8:2::5", "2001:db8:3::5", "2001:db8:9::5"]
        if family == "IPv6"
        else ["10.1.2.3", "10.2.2.3", "10.3.2.3", "10.9.2.3"]
    )
    named = [ipaddress.ip_network(text) for text in texts][: min(count, 3)]
    fillers = {
        ipaddress.ip_network(f"{i}.0.0.0/8")
        for i in range(100, 100 + count - len(named))
    }
    for handler_type in (CloudManager, _HandlerOf441):
        handler = handler_type._fresh()
        handler.ip_ranges["AWS"] = {*named, *fillers}
        handler.network_regions["AWS"] = {
            str(named[0]): "R1",
            str(named[1]): "R2",
        }
        assert len(handler.ip_ranges["AWS"]) == count

        verdicts = [handler.is_cloud_ip(ip, {"AWS:!R1"}) for ip in clients]

        assert verdicts == [False, True, count > 2, False], handler_type.__name__


_PROVIDERS_OF_THE_WARN_PIN = ("AWS", "Azure", "GCP")


def _the_providers_warned_of(lines: list[str]) -> list[str]:
    return [line.split()[4] for line in lines if "not populated" in line]


def _warned_of_in(
    order: list[str], empty: str, ranged_holds: bool, absent: str
) -> list[str]:
    """The providers a loop over ``order`` warns of: each one without ranges it
    meets before the first provider with ranges that holds the client."""
    warned = []
    for provider in order:
        if provider == empty:
            warned.append(provider)
        elif provider != absent and ranged_holds:
            break
    return warned


@pytest.mark.parametrize("position", [0, 1, 2], ids=["first", "middle", "last"])
@pytest.mark.parametrize(
    "client_ip", ["10.1.2.3", "1.2.3.4"], ids=["match", "no-match"]
)
def test_a_provider_without_ranges_is_warned_of_when_it_is_met_as_on_441(
    position: int, client_ip: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The family of the inside-the-grace pin: one of three blocked providers has no
    ranges (first, middle or last in the order the loop meets them), another is
    unknown to the handler, the others hold 10.0.0.0/8. Each side warns of the empty
    provider exactly when its own loop meets it before a provider that holds the
    client, and both reach the same verdict. The unknown provider is never warned of."""
    monkeypatch.setattr(cloud_handler_module, "time", _ClockOfTheCells)
    _ClockOfTheCells.now = 1000.0
    selectors = {*_PROVIDERS_OF_THE_WARN_PIN, "Nimbus"}
    order_of_ours = list(_parsed_cloud_selectors(frozenset(selectors))[0])
    empty = [name for name in order_of_ours if name != "Nimbus"][position]

    def verdict_and_warnings(
        handler_type: type[CloudManager], order: list[str]
    ) -> tuple[bool, list[str]]:
        handler = handler_type._fresh()
        recorded = _Recorded()
        handler.logger = logging.getLogger("pin.cloud_warn_order")
        handler.logger.propagate = False
        handler.logger.handlers[:] = [recorded]
        for name in _PROVIDERS_OF_THE_WARN_PIN:
            handler.ip_ranges[name] = (
                set() if name == empty else {ipaddress.ip_network("10.0.0.0/8")}
            )
        assert "Nimbus" not in handler.ip_ranges
        verdict = handler.is_cloud_ip(client_ip, selectors)
        return verdict, _the_providers_warned_of(recorded.lines)

    holds = client_ip == "10.1.2.3"
    ours = verdict_and_warnings(CloudManager, order_of_ours)
    order_of_441 = list(_parse_cloud_selectors(selectors)[0])
    bar = verdict_and_warnings(_HandlerOf441, order_of_441)

    assert ours == (holds, _warned_of_in(order_of_ours, empty, holds, "Nimbus"))
    assert bar == (holds, _warned_of_in(order_of_441, empty, holds, "Nimbus"))


@pytest.mark.parametrize(("count", "indexed"), [(1, False), (2, False), (3, True)])
def test_the_scan_takes_up_to_two_networks_and_the_index_the_rest(
    count: int, indexed: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert _cloud_range_scan._NETWORKS_CHEAPER_TO_SCAN == 2
    handler = CloudManager._fresh()
    handler.ip_ranges["AWS"] = {
        ipaddress.ip_network("10.0.0.0/8"),
        *(ipaddress.ip_network(f"{i}.0.0.0/8") for i in range(100, 99 + count)),
    }
    assert len(handler.ip_ranges["AWS"]) == count
    index_of = handler._index_of
    built: list[str] = []

    def spy(provider: str) -> NetworkIndex:
        built.append(provider)
        return index_of(provider)

    monkeypatch.setattr(handler, "_index_of", spy)

    assert handler.is_cloud_ip("10.1.2.3", {"AWS"}) is True
    assert handler.is_cloud_ip("8.8.8.8", {"AWS"}) is False

    assert built == (["AWS", "AWS"] if indexed else [])


def test_selector_sets_one_selector_apart_keep_their_own_memo_entries() -> None:
    handler = CloudManager._fresh()
    first, second = (
        ipaddress.ip_network("10.1.0.0/16"),
        ipaddress.ip_network("10.2.0.0/16"),
    )
    handler.ip_ranges["AWS"] = {first, second}
    handler.network_regions["AWS"] = {str(first): "R1", str(second): "R2"}
    _parsed_cloud_selectors.cache_clear()

    verdicts = {
        name: [handler.is_cloud_ip(ip, selectors) for ip in ("10.1.2.3", "10.2.2.3")]
        for name, selectors in (
            ("one carved", {"AWS:!R1"}),
            ("both carved", {"AWS:!R1", "AWS:!R2"}),
        )
    }

    info = _parsed_cloud_selectors.cache_info()
    assert (info.hits, info.misses, info.currsize) == (2, 2, 2)
    assert verdicts == {"one carved": [False, True], "both carved": [False, False]}
