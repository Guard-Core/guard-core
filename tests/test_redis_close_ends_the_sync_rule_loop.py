import asyncio
import logging
import time
from collections.abc import Callable
from unittest.mock import AsyncMock, MagicMock

import pytest

from guard_core.handlers._background_stop import background_task_is_live
from guard_core.handlers.dynamic_rule_handler import DynamicRuleManager
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig
from tests.bounded_threads import BARRIER_TIMEOUT_S
from tests.conftest import suite_redis_prefix
from tests.protocol_only_redis import REDIS_URL

_AFTER_THE_CLOSE_S = 1.5


async def _until(condition: Callable[[], bool], within: float) -> bool:
    deadline = time.monotonic() + within
    while not condition() and time.monotonic() < deadline:
        await asyncio.sleep(0.005)
    return condition()


async def test_a_close_ends_the_rule_loop_while_it_waits_for_its_next_cycle(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    config = SecurityConfig(
        enable_redis=True,
        redis_url=REDIS_URL,
        redis_prefix=suite_redis_prefix("wp-f7-rules"),
        enable_agent=True,
        agent_api_key="test-api-key",
        enable_dynamic_rules=True,
    )
    redis = RedisManager(config)
    await redis.initialize()
    agent = MagicMock(get_dynamic_rules=AsyncMock(return_value=None))
    manager = DynamicRuleManager._fresh(config)
    await manager.initialize_redis(redis)
    await manager.initialize_agent(agent)
    task = manager.update_task
    assert await _until(
        lambda: agent.get_dynamic_rules.call_count == 1, BARRIER_TIMEOUT_S
    )

    await redis.close()
    caplog.clear()
    ended = await _until(lambda: not background_task_is_live(task), _AFTER_THE_CLOSE_S)

    assert ended, "the rule loop outlived the close of the app's Redis"
    assert agent.get_dynamic_rules.call_count == 1
    assert [r.name for r in caplog.records if r.name.startswith("guard_core")] == []
