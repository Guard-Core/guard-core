import asyncio
import time
from collections.abc import Awaitable, Iterator
from datetime import datetime, timezone

import pytest

from guard_core.handlers.dynamic_rule_handler import DynamicRuleManager
from guard_core.models import DynamicRules, SecurityConfig

_UNSAFE = r"(a|aa)+$"
_PATTERNS = [
    "curl",
    r"bad[a-z]{2,6}bot",
    r"python-requests/\d{1,3}",
    _UNSAFE,
    r"sqlmap[^ ]{0,8}",
]


async def _apply(manager: DynamicRuleManager, **fields: object) -> None:
    rules = DynamicRules(
        rule_id="plan", version=1, timestamp=datetime.now(timezone.utc), **fields
    )
    await manager._apply_rules(rules)


@pytest.fixture(autouse=True)
def reset_singleton() -> Iterator[None]:
    DynamicRuleManager._instance = None
    yield
    DynamicRuleManager._instance = None


async def _max_loop_lag_while(work: Awaitable[None]) -> float:
    lags: list[float] = []
    stop = asyncio.Event()

    async def ticker() -> None:
        last = time.perf_counter()
        while not stop.is_set():
            await asyncio.sleep(0.005)
            now = time.perf_counter()
            lags.append(now - last - 0.005)
            last = now

    task = asyncio.create_task(ticker())
    await asyncio.sleep(0.05)
    await work
    stop.set()
    await task
    return max(lags)


@pytest.mark.asyncio
async def test_one_refused_pattern_drops_only_itself_and_the_loop_keeps_running(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = DynamicRuleManager(SecurityConfig(enable_redis=False))
    with caplog.at_level("WARNING"):
        lag = await _max_loop_lag_while(_apply(manager, blocked_user_agents=_PATTERNS))

    assert lag < 0.05
    assert manager.config.blocked_user_agents == [
        "curl",
        r"bad[a-z]{2,6}bot",
        r"python-requests/\d{1,3}",
        r"sqlmap[^ ]{0,8}",
    ]
    refusals = [r for r in caplog.records if "unsupported_syntax" in r.getMessage()]
    assert len(refusals) == 1
