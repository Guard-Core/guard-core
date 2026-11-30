"""The engine bounds and orders the agent stop: each handler within its own
`stop_timeout`, the once-guard cleared before the await, the scope slot after it
(LEDGER 6.1375, 6.1374)."""

import asyncio
import logging
from collections.abc import Awaitable, Callable
from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, patch

import pytest

from guard_core._utils.app_scope import app_scope_of
from guard_core.core.events.composite_handler import CompositeAgentHandler
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol

SHRUNK_WAIT_SECONDS = 0.02


class FakeAgent:
    def __init__(
        self,
        stop_timeout: float | None = None,
        hangs: bool = False,
        gated: bool = False,
    ) -> None:
        if stop_timeout is not None:
            self.config = SimpleNamespace(stop_timeout=stop_timeout)
        self.hangs = hangs
        self.stopping = asyncio.Event()
        self.release = asyncio.Event()
        self.gated = gated
        self.stops = 0
        self.events: list[object] = []

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        self.stops += 1
        self.stopping.set()
        if self.hangs:
            await asyncio.Event().wait()
        if self.gated:
            await self.release.wait()

    async def send_event(self, event: object) -> None:
        self.events.append(event)

    async def send_metric(self, metric: object) -> None:
        return None

    async def initialize_redis(self, redis_handler: object) -> None:
        return None

    async def flush_buffer(self) -> None:
        return None


def _handlers(*agents: FakeAgent) -> list[AgentHandlerProtocol]:
    return [cast(AgentHandlerProtocol, agent) for agent in agents]


@pytest.fixture
def recorded_bounds(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record the bound each FakeAgent.stop is awaited under, shrinking the wait."""
    bounds: list[float] = []
    real_wait_for = asyncio.wait_for

    async def spy(awaitable: Awaitable[object], timeout: float | None) -> object:
        if "FakeAgent.stop" not in getattr(awaitable, "__qualname__", ""):
            return await real_wait_for(awaitable, timeout)
        assert timeout is not None
        bounds.append(timeout)
        return await real_wait_for(awaitable, SHRUNK_WAIT_SECONDS)

    monkeypatch.setattr(asyncio, "wait_for", spy)
    return bounds


async def _finishes_within(
    seconds: float, call: Callable[[], Awaitable[object]]
) -> bool:
    try:
        await asyncio.wait_for(call(), seconds)
    except asyncio.TimeoutError:
        return False
    return True


async def _started(agent: FakeAgent, config: SecurityConfig) -> HandlerInitializer:
    initializer = HandlerInitializer(
        config=config, agent_handler=cast(AgentHandlerProtocol, agent)
    )
    with patch.object(initializer, "initialize_dynamic_rule_manager", AsyncMock()):
        await initializer.initialize_agent_integrations()
    return initializer


@pytest.mark.parametrize(("configured", "bound"), [(2.0, 3.0), (9.0, 10.0)])
async def test_the_bound_follows_the_handlers_own_stop_timeout(
    recorded_bounds: list[float], configured: float, bound: float
) -> None:
    composite = CompositeAgentHandler(_handlers(FakeAgent(stop_timeout=configured)))
    await composite.stop()
    assert recorded_bounds == [bound]


async def test_a_handler_without_a_config_gets_the_default_bound(
    recorded_bounds: list[float],
) -> None:
    composite = CompositeAgentHandler(_handlers(FakeAgent()))
    await composite.stop()
    assert recorded_bounds == [6.0]


async def test_a_hung_first_handler_does_not_starve_the_second(
    recorded_bounds: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    first, second = FakeAgent(stop_timeout=2.0, hangs=True), FakeAgent()
    composite = CompositeAgentHandler(_handlers(first, second))
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        await _finishes_within(3.0, composite.stop)
    assert second.stops == 1
    assert "did not finish stopping" in caplog.text


async def test_a_stop_cancelled_at_its_bound_is_not_repeated() -> None:
    agent = FakeAgent(hangs=True)
    initializer = await _started(agent, SecurityConfig())
    await _finishes_within(0.05, initializer.shutdown_agent_integrations)
    await _finishes_within(0.05, initializer.shutdown_agent_integrations)
    assert agent.stops == 1


async def test_the_once_guard_is_cleared_before_the_stop_awaits() -> None:
    agent = FakeAgent(gated=True)
    initializer = await _started(agent, SecurityConfig())
    stopping = asyncio.create_task(initializer.shutdown_agent_integrations())
    await agent.stopping.wait()
    guard_during_stop = initializer.composite_handler
    agent.release.set()
    await stopping
    assert guard_during_stop is None


async def test_an_event_sent_while_the_final_flush_runs_is_delivered() -> None:
    agent = FakeAgent(gated=True)
    config = SecurityConfig()
    initializer = await _started(agent, config)
    composite = initializer.composite_handler
    assert composite is not None
    stopping = asyncio.create_task(initializer.shutdown_agent_integrations())
    await agent.stopping.wait()
    slot_during_stop = app_scope_of(config).agent_handler
    assert slot_during_stop is not None
    assert id(slot_during_stop) == id(composite)
    await slot_during_stop.send_event(SimpleNamespace(event_type="late"))
    agent.release.set()
    await stopping
    assert len(agent.events) == 1
    assert app_scope_of(config).agent_handler is None


async def test_a_handler_without_a_config_is_bound_by_the_callers_fallback(
    recorded_bounds: list[float],
) -> None:
    composite = CompositeAgentHandler(_handlers(FakeAgent()))
    await composite.stop(fallback_seconds=2.0)
    assert recorded_bounds == [3.0]


async def test_a_handlers_own_stop_timeout_wins_over_the_callers_fallback(
    recorded_bounds: list[float],
) -> None:
    composite = CompositeAgentHandler(_handlers(FakeAgent(stop_timeout=9.0)))
    await composite.stop(fallback_seconds=2.0)
    assert recorded_bounds == [10.0]


async def test_a_direct_stop_logs_an_overrun_exactly_once_and_records_it(
    recorded_bounds: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    hung = FakeAgent(stop_timeout=2.0, hangs=True)
    composite = CompositeAgentHandler(_handlers(hung, FakeAgent()))
    overruns: list[tuple[object, float]] = []

    async def stop_and_collect() -> None:
        await composite.stop()
        overruns.extend(composite.overruns_of_last_stop)

    with caplog.at_level(logging.WARNING, logger="guard_core"):
        await _finishes_within(3.0, stop_and_collect)
    assert caplog.text.count("did not finish stopping") == 1
    assert [(o[0] is hung, o[1]) for o in overruns] == [(True, 3.0)]


async def test_a_caller_that_reports_overruns_itself_gets_them_without_the_log(
    recorded_bounds: list[float], caplog: pytest.LogCaptureFixture
) -> None:
    hung = FakeAgent(stop_timeout=2.0, hangs=True)
    composite = CompositeAgentHandler(_handlers(hung))
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        await composite.stop(report_overruns=False)
        overruns = composite.overruns_of_last_stop
    assert caplog.text.count("did not finish stopping") == 0
    assert [o.seconds for o in overruns] == [3.0]


async def test_the_initializers_shutdown_returns_the_overruns(
    recorded_bounds: list[float],
) -> None:
    initializer = await _started(
        FakeAgent(stop_timeout=2.0, hangs=True), SecurityConfig()
    )
    overruns = await initializer.shutdown_agent_integrations(report_overruns=False)
    assert [o.seconds for o in overruns] == [3.0]
    assert await initializer.shutdown_agent_integrations() == []
