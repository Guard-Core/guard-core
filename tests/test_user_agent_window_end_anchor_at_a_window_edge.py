from guard_core.models import SecurityConfig
from guard_core.utils import is_user_agent_allowed

END_ANCHORED_RUN = SecurityConfig(enable_redis=False, blocked_user_agents=["x{1,8}$"])


async def _hit(text: str) -> bool:
    return not await is_user_agent_allowed(text, END_ANCHORED_RUN)


async def test_an_end_anchored_run_is_tested_only_against_the_real_end() -> None:
    assert not await _hit("y" * 100 + "xxx" + "z" * 5)
    assert await _hit("y" * 100 + "xxx")


async def test_an_end_anchored_run_at_the_cap_edge_follows_the_whole_header() -> None:
    assert await _hit("y" * 504 + "x" * 8)
    assert not await _hit("x" * 8 + "y" * 504)
    assert await _hit("y" * 600 + "xxx")
