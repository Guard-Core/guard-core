import concurrent.futures
import re
import threading
import time
from collections.abc import Callable, Iterator
from typing import cast

import pytest

from guard_core.detection_engine import compiler as compiler_module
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


@pytest.fixture
def fresh_regex_pool(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    pool = concurrent.futures.ThreadPoolExecutor(
        max_workers=compiler_module._SHARED_EXECUTOR_MAX_WORKERS
    )
    monkeypatch.setattr(compiler_module, "_shared_executor", pool)
    yield
    pool.shutdown(wait=False, cancel_futures=True)


class _ScriptedPattern:
    pattern = "scripted"

    def __init__(self, steps: list[Callable[[int], re.Match | None]]) -> None:
        self._steps = steps
        self._calls = 0

    def search(self, content: str, pos: int = 0) -> re.Match | None:
        step = self._steps[min(self._calls, len(self._steps) - 1)]
        self._calls += 1
        return step(pos)


def _accept_every_match(
    monkeypatch: pytest.MonkeyPatch, rejects: Callable[[re.Match], bool] | None = None
) -> None:
    def build(
        pattern: re.Pattern[str],
        match: re.Match[str],
        category: str,
        pattern_start: float,
        context: str = "unknown",
        binary_prefix: object = None,
    ) -> dict[str, object] | None:
        if rejects is not None and rejects(match):
            return None
        return {"type": "regex", "match": match.group(), "position": match.start()}

    monkeypatch.setattr(_suspatterns_regex, "_build_regex_threat", build)


async def _retry(
    manager: SusPatternsManager,
    pattern: "re.Pattern[str] | _ScriptedPattern",
    content: str,
) -> tuple[dict | None, bool]:
    return await manager._check_regex_pattern_with_retry(
        cast("re.Pattern[str]", pattern),
        content,
        CLIENT,
        time.monotonic(),
        "sqli",
        "unknown",
    )


def _matching_after_a_pause(
    content: str, seconds: float, source: str = "Y"
) -> Callable[[int], re.Match | None]:
    """A search that matches after a pause, so the caller is still waiting on it."""

    def step(pos: int) -> re.Match | None:
        time.sleep(seconds)
        return re.compile(source).search(content, pos)

    return step


def _blocked_until(
    release: threading.Event, content: str
) -> Callable[[int], re.Match | None]:
    def step(pos: int) -> re.Match | None:
        release.wait(5.0)
        return re.compile(r"a").search(content, pos)

    return step


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_an_accepted_candidate_is_returned_while_the_next_search_is_blocked(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)
    release = threading.Event()
    pattern = _ScriptedPattern(
        [_matching_after_a_pause("YZ", 0.2), _blocked_until(release, "YZ")]
    )

    try:
        started = time.monotonic()
        result = await _retry(manager, pattern, "YZ")
        elapsed = time.monotonic() - started
        still_blocked = not release.is_set()
    finally:
        release.set()

    assert result == ({"type": "regex", "match": "Y", "position": 0}, False)
    assert still_blocked
    assert elapsed < _BUDGET / 2


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_blocked_row_leaves_no_busy_pool_thread_behind(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: True)
    monkeypatch.setattr(compiler_module, "_DEFAULT_MAX_SCAN_SECONDS", _BUDGET)
    release = threading.Event()
    pattern = _ScriptedPattern(
        [_matching_after_a_pause("aa", 0.0, "a"), _blocked_until(release, "aa")]
        + [lambda pos: re.compile(r"a").search("aa", pos)] * 50
    )

    try:
        result = await _retry(manager, pattern, "aa")
    finally:
        release.set()
    calls_at_verdict = pattern._calls
    sentinel = compiler_module.shared_regex_executor().submit(lambda: "free")

    assert result == (None, True)
    assert sentinel.result(timeout=2.0) == "free"
    assert pattern._calls == calls_at_verdict
