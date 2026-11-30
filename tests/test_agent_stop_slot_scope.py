"""Stopping one warm state's agent leaves the agent slot of another warm state on the
same config (LEDGER 6.1374)."""

from guard_core._utils.app_scope import app_scope_of
from guard_core.models import SecurityConfig
from tests.test_agent_stop_bound import FakeAgent, _started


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
