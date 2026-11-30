"""The agent stop clears the once-guard before it runs and the agent slot after it, and
stopping one warm state's agent leaves the agent slot of another warm state on the
same config (LEDGER 6.1374, 6.1375). Async-only twins of the bound pins live in
test_agent_stop_bound.py; this file is mirrored to the sync tree."""

from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, patch

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.app_scope import app_scope_of
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol


class FakeAgent:
    def __init__(self) -> None:
        self.stops = 0
        self.events: list[object] = []

    def start(self) -> None:
        return None

    def stop(self) -> None:
        self.stops += 1

    def send_event(self, event: object) -> None:
        self.events.append(event)

    def send_metric(self, metric: object) -> None:
        return None

    def initialize_redis(self, redis_handler: object) -> None:
        return None

    def flush_buffer(self) -> None:
        return None


def _started(agent: FakeAgent, config: SyncSecurityConfig) -> HandlerInitializer:
    initializer = HandlerInitializer(
        config=config, agent_handler=cast(SyncAgentHandlerProtocol, agent)
    )
    with patch.object(initializer, "initialize_dynamic_rule_manager", MagicMock()):
        initializer.initialize_agent_integrations()
    return initializer


def test_the_once_guard_is_cleared_while_the_stop_runs() -> None:
    config = SyncSecurityConfig()
    seen: dict[str, object] = {}
    holder: list[HandlerInitializer] = []

    class Probing(FakeAgent):
        def stop(self) -> None:
            super().stop()
            seen["guard"] = holder[0].composite_handler

    initializer = _started(Probing(), config)
    holder.append(initializer)
    initializer.shutdown_agent_integrations()
    assert seen["guard"] is None


def test_an_event_sent_while_the_final_flush_runs_is_delivered() -> None:
    config = SyncSecurityConfig()
    delivered: list[object] = []
    seen: dict[str, object] = {}

    class Probing(FakeAgent):
        def stop(self) -> None:
            super().stop()
            slot = app_scope_of(config).agent_handler
            seen["slot"] = slot
            assert slot is not None
            slot.send_event(SimpleNamespace(event_type="late"))
            delivered.extend(self.events)

    initializer = _started(Probing(), config)
    composite = initializer.composite_handler
    initializer.shutdown_agent_integrations()
    assert seen["slot"] is composite
    assert len(delivered) == 1
    assert app_scope_of(config).agent_handler is None


def test_the_first_of_two_warm_states_stopping_leaves_the_second_its_slot() -> None:
    config = SyncSecurityConfig()
    first_agent, second_agent = FakeAgent(), FakeAgent()
    first = _started(first_agent, config)
    second = _started(second_agent, config)
    scope = app_scope_of(config)
    assert scope.agent_handler is second.composite_handler
    first.shutdown_agent_integrations()
    assert scope.agent_handler is second.composite_handler
    assert second_agent.stops == 0


def test_the_second_of_two_warm_states_stopping_hands_the_slot_to_the_first() -> None:
    config = SyncSecurityConfig()
    first = _started(FakeAgent(), config)
    second = _started(FakeAgent(), config)
    first_composite = first.composite_handler
    second.shutdown_agent_integrations()
    assert app_scope_of(config).agent_handler is first_composite
    first.shutdown_agent_integrations()
    assert app_scope_of(config).agent_handler is None
