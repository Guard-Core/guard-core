"""The agent stop clears the once-guard before it runs and the agent slot after it, and
stopping one warm state's agent leaves the agent slot of another warm state on the
same config (LEDGER 6.1374, 6.1375). Async-only twins of the bound pins live in
test_agent_stop_bound.py; this file is mirrored to the sync tree."""

from types import SimpleNamespace
from typing import cast
from unittest.mock import AsyncMock, patch

from guard_core._utils.app_scope import app_scope_of
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol


class FakeAgent:
    def __init__(self) -> None:
        self.stops = 0
        self.events: list[object] = []

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        self.stops += 1

    async def send_event(self, event: object) -> None:
        self.events.append(event)

    async def send_metric(self, metric: object) -> None:
        return None

    async def initialize_redis(self, redis_handler: object) -> None:
        return None

    async def flush_buffer(self) -> None:
        return None


async def _started(agent: FakeAgent, config: SecurityConfig) -> HandlerInitializer:
    initializer = HandlerInitializer(
        config=config, agent_handler=cast(AgentHandlerProtocol, agent)
    )
    with patch.object(initializer, "initialize_dynamic_rule_manager", AsyncMock()):
        await initializer.initialize_agent_integrations()
    return initializer


async def test_the_once_guard_is_cleared_while_the_stop_runs() -> None:
    config = SecurityConfig()
    seen: dict[str, object] = {}
    holder: list[HandlerInitializer] = []

    class Probing(FakeAgent):
        async def stop(self) -> None:
            await super().stop()
            seen["guard"] = holder[0].composite_handler

    initializer = await _started(Probing(), config)
    holder.append(initializer)
    await initializer.shutdown_agent_integrations()
    assert seen["guard"] is None


async def test_an_event_sent_while_the_final_flush_runs_is_delivered() -> None:
    config = SecurityConfig()
    delivered: list[object] = []
    seen: dict[str, object] = {}

    class Probing(FakeAgent):
        async def stop(self) -> None:
            await super().stop()
            slot = app_scope_of(config).agent_handler
            seen["slot"] = slot
            assert slot is not None
            await slot.send_event(SimpleNamespace(event_type="late"))
            delivered.extend(self.events)

    initializer = await _started(Probing(), config)
    composite = initializer.composite_handler
    await initializer.shutdown_agent_integrations()
    assert seen["slot"] is composite
    assert len(delivered) == 1
    assert app_scope_of(config).agent_handler is None


async def test_the_first_of_two_warm_states_stopping_leaves_the_second_its_slot() -> (
    None
):
    config = SecurityConfig()
    first_agent, second_agent = FakeAgent(), FakeAgent()
    first = await _started(first_agent, config)
    second = await _started(second_agent, config)
    scope = app_scope_of(config)
    assert scope.agent_handler is second.composite_handler
    await first.shutdown_agent_integrations()
    assert scope.agent_handler is second.composite_handler
    assert second_agent.stops == 0


async def test_the_second_of_two_warm_states_stopping_hands_the_slot_to_the_first() -> (
    None
):
    config = SecurityConfig()
    first = await _started(FakeAgent(), config)
    second = await _started(FakeAgent(), config)
    first_composite = first.composite_handler
    await second.shutdown_agent_integrations()
    assert app_scope_of(config).agent_handler is first_composite
    await first.shutdown_agent_integrations()
    assert app_scope_of(config).agent_handler is None
