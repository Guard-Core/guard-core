"""Row 6.1232: the internal-host boundary check reads a bounded window per candidate.

A clean text/plain body of repeated ``" 10.0.0.1?"`` has one internal-host candidate
per ten characters. dec43595 searched the whole prefix before each candidate, so the
characters its regexes read grew with the square of the body. The pin counts, not
times: every compiled pattern of the two host modules is wrapped to add the span it
was asked to read, and the span read at n = 4000 may be at most 4.5 times the span
read at n = 1000 (linear is 4).
"""

import re
import sys
from collections.abc import Iterator

import pytest

from guard_core.handlers import _suspatterns_sources
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

SIZES = (1000, 2000, 4000)
MAX_GROWTH_FOR_4X_THE_BODY = 4.5


class _SpanCounter:
    """A compiled pattern that adds the span of every search, match and fullmatch."""

    def __init__(self, pattern: re.Pattern[str], tally: list[int]) -> None:
        self._pattern = pattern
        self._tally = tally

    def _counted(self, string: str, pos: int, endpos: int) -> None:
        self._tally[0] += 1
        self._tally[1] += max(0, min(endpos, len(string)) - pos)

    def search(
        self, string: str, pos: int = 0, endpos: int = sys.maxsize
    ) -> re.Match[str] | None:
        self._counted(string, pos, endpos)
        return self._pattern.search(string, pos, endpos)

    def match(
        self, string: str, pos: int = 0, endpos: int = sys.maxsize
    ) -> re.Match[str] | None:
        self._counted(string, pos, endpos)
        return self._pattern.match(string, pos, endpos)

    def fullmatch(
        self, string: str, pos: int = 0, endpos: int = sys.maxsize
    ) -> re.Match[str] | None:
        self._counted(string, pos, endpos)
        return self._pattern.fullmatch(string, pos, endpos)

    def __getattr__(self, name: str) -> object:
        return getattr(self._pattern, name)


@pytest.fixture
def tally(monkeypatch: pytest.MonkeyPatch) -> Iterator[list[int]]:
    calls_and_span = [0, 0]
    prefix = _suspatterns_sources.__name__.rpartition("_suspatterns_")[0]
    for module_name, module in list(sys.modules.items()):
        if module is None or not module_name.startswith(prefix + "_suspatterns_"):
            continue
        for name, value in list(vars(module).items()):
            if isinstance(value, re.Pattern):
                monkeypatch.setattr(module, name, _SpanCounter(value, calls_and_span))
    yield calls_and_span


async def _span_read_for(count: int, tally: list[int]) -> tuple[int, int]:
    body = (" 10.0.0.1?" * count).encode()
    request = MockGuardRequest(
        path="/",
        method="POST",
        headers={"content-type": "text/plain", "content-length": str(len(body))},
        body_content=body,
    )
    tally[:] = [0, 0]
    result = await detect_penetration_attempt(
        request, SecurityConfig(enable_redis=False)
    )
    assert result.is_threat is False
    return tally[0], tally[1]


@pytest.mark.asyncio
async def test_the_counter_fires_and_the_span_grows_linearly(tally: list[int]) -> None:
    read = {n: await _span_read_for(n, tally) for n in SIZES}
    assert read[1000][0] > 0 and read[1000][1] > 0, read
    for smaller, larger in ((1000, 4000), (1000, 2000)):
        factor = larger // smaller
        allowed = MAX_GROWTH_FOR_4X_THE_BODY * factor / 4
        assert read[larger][1] <= allowed * read[smaller][1], read
        assert read[larger][0] <= allowed * read[smaller][0], read
