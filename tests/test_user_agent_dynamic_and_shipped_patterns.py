"""Dynamic rule updates drop only the refused pattern (one warning per pattern, none
per request), and every pattern the ecosystem ships parses as accepted."""

import ast
import logging
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from guard_core._utils.access_control import is_user_agent_allowed
from guard_core.handlers.dynamic_rule_handler import DynamicRuleManager
from guard_core.models import DynamicRules, SecurityConfig

ROOT = next(
    parent
    for parent in Path(__file__).resolve().parents
    if (parent / "pyproject.toml").exists()
)
REFUSED = [r"(a+)+$", r"bot[a-z]+x", "(?<=a)b"]
ACCEPTED = ["curl", r"sqlmap/[0-9]{1,3}", r"^evil", r"bad.*bot"]

# The patterns of the ecosystem's other repos, read on 2026-11-18: the adapters' README
# and docs examples (fastapi-guard, flaskapi-guard, djapi-guard, tornadoapi-guard), the
# MCP server's docs corpus (guard_core_mcp/_docs) and the SaaS playground placeholders.
# The SaaS backend seeds no user-agent rule (grep of backend/ for blocked_user_agents:
# schema fields only, no default value).
SHIPPED_ELSEWHERE = [
    "curl",
    "wget",
    "badbot",
    "BadBot",
    "scrapy",
    "nikto",
    "sqlmap",
    "crawler",
    "bot",
    "spider",
    r".*bot.*",
    r".*crawler.*",
    r".*spider.*",
    r".*scraper.*",
    r"curl.*",
    r"wget.*",
    r"Python-urllib.*",
    r"Python-requests.*",
    r"PostmanRuntime.*",
    r".*sqlmap.*",
    r".*nikto.*",
    r".*nmap.*",
    r".*masscan.*",
    r".*nessus.*",
    r".*burp.*",
]


@pytest.fixture(autouse=True)
def reset_singleton() -> None:
    DynamicRuleManager._instance = None


async def _apply(manager: DynamicRuleManager, patterns: list[str]) -> None:
    await manager._apply_rules(
        DynamicRules(
            rule_id="ua",
            version=1,
            timestamp=datetime.now(timezone.utc),
            blocked_user_agents=patterns,
        )
    )


async def test_a_dynamic_update_with_refused_patterns_keeps_the_rest_matching(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = DynamicRuleManager(SecurityConfig(enable_redis=False))

    with caplog.at_level(logging.WARNING):
        await _apply(manager, [*REFUSED, *ACCEPTED])

    assert manager.config.blocked_user_agents == ACCEPTED
    refusals = [r for r in caplog.records if "unsupported_syntax" in r.getMessage()]
    assert len(refusals) == len(REFUSED)
    assert all("Nearest accepted form" in r.getMessage() for r in refusals)

    caplog.clear()
    with caplog.at_level(logging.WARNING):
        for _ in range(5):
            assert await is_user_agent_allowed("Mozilla/5.0", manager.config)
            assert not await is_user_agent_allowed("CURL/8.0", manager.config)
            assert not await is_user_agent_allowed("evil-scanner", manager.config)
            assert not await is_user_agent_allowed("sqlmap/1.7", manager.config)
    assert caplog.records == []


async def test_the_request_path_never_raises_on_a_refused_pattern_in_the_list() -> None:
    config = SecurityConfig(enable_redis=False)
    config.blocked_user_agents.extend([*REFUSED, "curl"])

    assert not await is_user_agent_allowed("curl/8", config)
    assert await is_user_agent_allowed("Mozilla", config)


def test_the_rule_model_carries_a_refused_pattern_without_raising() -> None:
    rules = DynamicRules(
        rule_id="ua",
        version=1,
        timestamp=datetime.now(timezone.utc),
        blocked_user_agents=REFUSED,
    )

    assert rules.blocked_user_agents == REFUSED


def _accepted(pattern: str) -> bool:
    try:
        SecurityConfig(enable_redis=False, blocked_user_agents=[pattern])
    except ValidationError:
        return False
    return True


@pytest.mark.parametrize("pattern", SHIPPED_ELSEWHERE)
def test_every_pattern_the_ecosystem_ships_is_accepted(pattern: str) -> None:
    assert _accepted(pattern)


_LIST = re.compile(
    r"(?:blocked_user_agents\s*=|block_user_agents\()\s*(\[[^\]]*\])", re.DOTALL
)


def _documented_lists() -> list[tuple[str, list[str]]]:
    found: list[tuple[str, list[str]]] = []
    for path in [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]:
        for block in _LIST.findall(path.read_text(encoding="utf-8")):
            try:
                value = ast.literal_eval(block)
            except (ValueError, SyntaxError):
                continue
            found.append((str(path.relative_to(ROOT)), [str(v) for v in value]))
    return found


def test_every_pattern_this_repos_readme_and_docs_show_is_accepted() -> None:
    lists = _documented_lists()

    assert lists
    for source, patterns in lists:
        for pattern in patterns:
            assert _accepted(pattern), (source, pattern)


def test_the_engine_ships_no_default_blocked_user_agent() -> None:
    assert SecurityConfig(enable_redis=False).blocked_user_agents == []
