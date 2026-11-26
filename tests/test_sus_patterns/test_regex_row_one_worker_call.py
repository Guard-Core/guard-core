import concurrent.futures
import re
import time
from collections.abc import Callable, Iterator
from typing import cast

import pytest

from guard_core.detection_engine import compiler as compiler_module
from guard_core.detection_engine.binary_prefix import BinaryPrefix
from guard_core.handlers import _suspatterns_regex
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CLIENT = "203.0.113.9"
_TIMEOUT = 0.3


@pytest.fixture
def manager(monkeypatch: pytest.MonkeyPatch) -> Iterator[SusPatternsManager]:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    instance = SusPatternsManager(
        SecurityConfig(detection_compiler_timeout=_TIMEOUT, enable_redis=False)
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
    """A pattern whose n-th search runs the n-th step, a deterministic timeout seam."""

    pattern = "scripted"

    def __init__(self, steps: list[Callable[[int], re.Match | None]]) -> None:
        self._steps = steps
        self._calls = 0

    def search(self, content: str, pos: int = 0) -> re.Match | None:
        step = self._steps[min(self._calls, len(self._steps) - 1)]
        self._calls += 1
        return step(pos)


def _burn_cpu(seconds: float) -> None:
    end = time.thread_time() + seconds
    while time.thread_time() < end:
        pass


def _accept_every_match(
    monkeypatch: pytest.MonkeyPatch, rejects: Callable[[re.Match], bool] | None = None
) -> None:
    def build(
        pattern: re.Pattern[str],
        match: re.Match[str],
        category: str,
        pattern_start: float,
        context: str = "unknown",
        binary_prefix: BinaryPrefix | None = None,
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


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_dense_row_costs_one_regex_worker_call_not_one_per_candidate(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    real = _suspatterns_regex.submit_to_regex_executor

    def counting(
        work: Callable[[], object],
        executor: concurrent.futures.ThreadPoolExecutor | None = None,
    ) -> object:
        calls.append(1)
        return real(work, executor)

    monkeypatch.setattr(_suspatterns_regex, "submit_to_regex_executor", counting)
    _accept_every_match(monkeypatch, rejects=lambda match: True)

    result = await _retry(manager, re.compile(r" 10\.0\.0\.1\?"), " 10.0.0.1?" * 50)

    assert result == (None, False)
    assert len(calls) == 1


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_an_empty_match_hides_no_non_empty_match_the_loop_would_reach(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: match.group() == "")

    result = await _retry(manager, re.compile(r"(?=a)|a"), "a")

    assert result == (None, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_the_first_accepted_candidate_in_text_order_is_reported(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)

    result = await _retry(manager, re.compile(r"xx|yy"), "xx yy")

    assert result == ({"type": "regex", "match": "xx", "position": 0}, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_candidate_inside_a_rejected_match_is_not_reported_as_on_v440(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: match.group() == "abcd")

    result = await _retry(manager, re.compile(r"abcd|bc"), "abcd")

    assert result == (None, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_many_fast_candidates_never_add_up_to_a_timeout(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: True)
    pattern = _ScriptedPattern(
        [lambda pos: re.compile(r"a").search("a" * 2000, pos)] * 2000
        + [lambda pos: None]
    )

    result = await _retry(manager, pattern, "a" * 2000)

    assert result == (None, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_one_slow_last_search_still_times_out_as_on_v440(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: True)

    def slow_end(pos: int) -> None:
        _burn_cpu(_TIMEOUT * 1.2)
        return None

    pattern = _ScriptedPattern(
        [lambda pos: re.compile(r"a").search("aaa", pos)] * 3 + [slow_end]
    )

    result = await _retry(manager, pattern, "aaa")

    assert result == (None, True)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_slow_search_that_matches_is_not_a_timeout_and_a_threat_after_it_wins(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)

    def slow_match(pos: int) -> re.Match | None:
        _burn_cpu(_TIMEOUT * 1.2)
        return re.compile(r"a").search("aa", pos)

    pattern = _ScriptedPattern([slow_match, lambda pos: None])

    result = await _retry(manager, pattern, "aa")

    assert result == ({"type": "regex", "match": "a", "position": 0}, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_match_that_lands_past_the_wall_backstop_times_out_as_on_441ad1fb(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)
    monkeypatch.setattr(compiler_module, "_DEFAULT_MAX_SCAN_SECONDS", _TIMEOUT)

    def slow_match(pos: int) -> re.Match | None:
        _burn_cpu(_TIMEOUT * 1.2)
        return re.compile(r"a").search("aa", pos)

    pattern = _ScriptedPattern([slow_match, lambda pos: None])

    result = await _retry(manager, pattern, "aa")

    assert result == (None, True)


class _EmptyMatchAtEndPattern:
    """`\\b` on a text that every candidate rejects. A loop that never ends stops at
    the 50th search, so a red pin fails by its own assertion instead of hanging."""

    pattern = r"\b"

    def __init__(self) -> None:
        self.calls = 0

    def search(self, content: str, pos: int = 0) -> re.Match | None:
        self.calls += 1
        if self.calls > 50:
            return None
        return re.compile(self.pattern).search(content, pos)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_an_empty_match_at_the_end_of_the_text_ends_the_row(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: True)
    pattern = _EmptyMatchAtEndPattern()

    result = await _retry(manager, cast("re.Pattern[str]", pattern), "b")

    assert result == (None, False)
    assert pattern.calls <= len("b") + 2


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_an_accepted_candidate_ends_the_row_before_a_later_catastrophic_search(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)
    monkeypatch.setattr(compiler_module, "_DEFAULT_MAX_SCAN_SECONDS", _TIMEOUT)

    def slow_end(pos: int) -> None:
        _burn_cpu(_TIMEOUT * 3)
        return None

    pattern = _ScriptedPattern(
        [lambda pos: re.compile(r"[XY]").search("YX", pos), slow_end]
    )

    result = await _retry(manager, pattern, "YX")

    assert result == ({"type": "regex", "match": "Y", "position": 0}, False)


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_slow_rejected_match_is_not_a_timeout(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch, rejects=lambda match: True)

    def slow_match(pos: int) -> re.Match | None:
        _burn_cpu(_TIMEOUT * 1.2)
        return re.compile(r"a").search("a" * 2000, pos)

    def fast(pos: int) -> re.Match | None:
        return re.compile(r"a").search("a" * 2000, pos)

    pattern = _ScriptedPattern([fast, slow_match] + [fast] * 600 + [lambda pos: None])

    result = await _retry(manager, pattern, "a" * 2000)

    assert result == (None, False)
    assert pattern._calls > 2


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_the_worker_starts_no_search_after_an_accepted_candidate(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)

    def slow_reject(pos: int) -> re.Match | None:
        _burn_cpu(0.05)
        return re.compile(r"Z").search("Z" * 200, pos)

    pattern = _ScriptedPattern(
        [lambda pos: re.compile(r"Y").search("Y" + "Z" * 100, pos)]
        + [slow_reject] * 100
    )

    result = await _retry(manager, pattern, "Y" + "Z" * 100)

    assert result == ({"type": "regex", "match": "Y", "position": 0}, False)
    assert pattern._calls <= 5


@pytest.mark.usefixtures("fresh_regex_pool")
async def test_a_request_after_a_timeout_gets_the_verdict_of_a_fresh_manager(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    _accept_every_match(monkeypatch)

    def slow_none(pos: int) -> None:
        _burn_cpu(_TIMEOUT * 1.2)
        return None

    timed_out = await _retry(manager, _ScriptedPattern([slow_none]), "xx yy")
    after = await _retry(manager, re.compile(r"xx|yy"), "xx yy")
    fresh = await _retry(
        SusPatternsManager(
            SecurityConfig(detection_compiler_timeout=_TIMEOUT, enable_redis=False)
        ),
        re.compile(r"xx|yy"),
        "xx yy",
    )

    assert timed_out == (None, True)
    assert after == fresh == ({"type": "regex", "match": "xx", "position": 0}, False)
