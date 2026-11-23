import asyncio
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import cast

import pytest

from guard_core.handlers import _suspatterns_regex
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CLIENT = "203.0.113.9"
_BUDGET = 3.0


@pytest.fixture
def manager(monkeypatch: pytest.MonkeyPatch) -> Iterator[SusPatternsManager]:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    instance = SusPatternsManager(
        SecurityConfig(detection_compiler_timeout=_BUDGET, enable_redis=False)
    )
    instance._compiler = None
    yield instance


class _ScriptedPattern:
    pattern = "scripted"

    def __init__(self, steps: list[Callable[[int], re.Match | None]]) -> None:
        self._steps = steps
        self._calls = 0

    def search(self, content: str, pos: int = 0) -> re.Match | None:
        step = self._steps[min(self._calls, len(self._steps) - 1)]
        self._calls += 1
        return step(pos)


def _matching_after_a_pause(
    content: str, seconds: float
) -> Callable[[int], re.Match | None]:
    def step(pos: int) -> re.Match | None:
        time.sleep(seconds)
        return re.compile("a").search(content, pos)

    return step


def _blocked_until(
    release: threading.Event, content: str
) -> Callable[[int], re.Match | None]:
    def step(pos: int) -> re.Match | None:
        release.wait(5.0)
        return re.compile("a").search(content, pos)

    return step


async def _retry(
    manager: SusPatternsManager, pattern: _ScriptedPattern, content: str
) -> tuple[dict | None, bool]:
    return await manager._check_regex_pattern_with_retry(
        cast("re.Pattern[str]", pattern),
        content,
        CLIENT,
        time.monotonic(),
        "sqli",
        "unknown",
    )


async def test_a_departed_caller_ends_the_worker_at_its_next_search(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_suspatterns_regex, "_build_regex_threat", lambda *a, **k: None)
    release = threading.Event()
    pattern = _ScriptedPattern(
        [_matching_after_a_pause("aaaa", 0.0), _blocked_until(release, "aaaa")]
        + [lambda pos: re.compile("a").search("aaaa", pos)] * 50
    )
    raised: list[object] = []
    monkeypatch.setattr(threading, "excepthook", raised.append)
    task = asyncio.ensure_future(_retry(manager, pattern, "aaaa"))
    while pattern._calls < 2:
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    await asyncio.sleep(0.2)

    assert raised == []
    assert pattern._calls == 2
