from guard_core.models import SyncSecurityConfig
from guard_core.sync.utils import is_user_agent_allowed

END_ANCHORED_RUN = SyncSecurityConfig(
    enable_redis=False, blocked_user_agents=["x{1,8}$"]
)


def _hit(text: str) -> bool:
    return not is_user_agent_allowed(text, END_ANCHORED_RUN)


def test_an_end_anchored_run_is_tested_only_against_the_real_end() -> None:
    assert not _hit("y" * 100 + "xxx" + "z" * 5)
    assert _hit("y" * 100 + "xxx")


def test_an_end_anchored_run_at_the_cap_edge_follows_the_whole_header() -> None:
    assert _hit("y" * 504 + "x" * 8)
    assert not _hit("x" * 8 + "y" * 504)
    assert _hit("y" * 600 + "xxx")
