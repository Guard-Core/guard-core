"""A request whose every regex row hits the slow-matching shape (a matching search of
1.2 x the compiler timeout) answers within the request's scan time budget, with the
verdict 441ad1fb gives: the rows already reported are kept and the budget threat is
added. The bound is the budget (`_scan_time_budget_exhausted` in
guard_core/_utils/detection_scan.py, read by `_scan_budget_spent` between rows in
`_check_regex_patterns` and per judged candidate in `_judge_row_while_it_runs`)."""

import re
import time
from collections.abc import Iterator

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.detection_scan import _scan_value_budget
from guard_core.sync.detection_engine import compiler as compiler_module
from guard_core.sync.handlers.suspatterns_handler import SusPatternsManager

_TIMEOUT = 0.3
_BUDGET = 1.0
_ROWS = 12


def _burn_cpu(seconds: float) -> None:
    end = time.thread_time() + seconds
    while time.thread_time() < end:
        pass


class _SlowMatchingRow:
    """A custom row whose first search matches after 1.2 x the timeout of CPU."""

    def __init__(self, number: int) -> None:
        self.pattern = f"slow-matching-row-{number}"
        self._calls = 0

    def search(self, content: str, pos: int = 0) -> re.Match | None:
        self._calls += 1
        if self._calls > 1:
            return None
        _burn_cpu(_TIMEOUT * 1.2)
        return re.compile(r"a").search("aa", pos)


@pytest.fixture
def slow_rows(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    monkeypatch.setattr(compiler_module, "_DEFAULT_MAX_SCAN_SECONDS", _BUDGET)
    rows = [(_SlowMatchingRow(n), ["request_body"], "custom") for n in range(_ROWS)]

    def scripted_rows(self: SusPatternsManager) -> list:
        return list(rows)

    monkeypatch.setattr(SusPatternsManager, "_rows_to_scan", scripted_rows)
    yield


@pytest.mark.usefixtures("slow_rows")
def test_every_row_on_the_slow_matching_shape_ends_at_the_budget() -> None:
    manager = SusPatternsManager(
        SyncSecurityConfig(detection_compiler_timeout=_TIMEOUT, enable_redis=False)
    )
    manager._compiler = None
    started = time.monotonic()
    with _scan_value_budget(1000, max_scan_seconds=_BUDGET):
        result = manager.detect(
            content="aa", ip_address="203.0.113.9", context="request_body"
        )
    elapsed = time.monotonic() - started

    # twelve rows of 0.36 s would take 4.3 s; the budget ends the scan after about
    # three rows, plus the one in flight
    assert elapsed < _BUDGET + _TIMEOUT * 1.2 + 0.6, elapsed
    assert result["is_threat"] is True
    assert "scan_time_budget_exhausted" in [t.get("pattern") for t in result["threats"]]
