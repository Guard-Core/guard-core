import re

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import is_user_agent_allowed

PATTERNS = [
    "curl",
    "bot",
    "^curl",
    "curl$",
    "bot$",
    r"bad-?scanner[0-9]{0,3}",
    r"(?:sqlmap|nikto|masscan)",
    r"^Mozilla.*curl/8",
]


def _full(pattern: str, text: str) -> bool:
    return re.search(pattern.replace("$", r"\Z"), text, re.I | re.A) is not None


async def _blocked(pattern: str, text: str) -> bool:
    config = SecurityConfig(blocked_user_agents=[pattern])
    return not await is_user_agent_allowed(text, config)


@pytest.mark.parametrize("padding", [0, 255, 256, 400, 505])
async def test_a_blocked_name_inside_the_cap_is_found(padding: int) -> None:
    assert await _blocked("sqlmap", "a" * padding + "sqlmap")


@pytest.mark.parametrize("padding", [507, 600, 8192])
async def test_padding_past_512_octets_is_blocked_whatever_the_name(
    padding: int,
) -> None:
    assert await _blocked("sqlmap", "a" * padding + "sqlmap")
    assert await _blocked("sqlmap", "a" * (513 + padding))


async def test_an_anchored_pattern_with_no_joiner_never_triggers_over_length() -> None:
    assert not await _blocked("^curl/", "Mozilla/5.0 " + "a" * 8192)
    assert await _blocked("^curl/", "curl/8.0 " + "a" * 8192)


@pytest.mark.parametrize("pattern", PATTERNS)
@pytest.mark.parametrize(
    "text",
    ["", "curl", "xcurl", "bot", "robot", "curl/8", "Mozilla curl/8", "badscanner12"]
    + ["nikto/2", "xx masscan", "a" * 100 + "curl", "a bot "],
)
async def test_every_verdict_equals_the_whole_header_search(
    pattern: str, text: str
) -> None:
    assert await _blocked(pattern, text) == _full(pattern, text)
