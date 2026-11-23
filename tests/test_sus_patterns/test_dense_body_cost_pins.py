"""Count pins for the dense-body cells of rows 6.1262, 6.1271, 6.1274 and 6.1263: how
often the engine calls the steps that cost on a dense body. Counts of calls, so they do
not move with load or with the interpreter (an opcode count does)."""

import re
import time
from collections.abc import Callable
from unittest.mock import patch

import pytest

from guard_core.detection_engine.preprocessor import ContentPreprocessor
from guard_core.handlers import _suspatterns_applicable, _suspatterns_regex
from guard_core.handlers import _suspatterns_views as views_module
from guard_core.handlers import suspatterns_handler as handler_module
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt

CLIENT = "203.0.113.9"
DENSE_25_KB = (" 10.0.0.1?" * 25 * 1024)[: 25 * 1024]


class _State:
    pass


class _Request:
    method = "POST"
    client_host = CLIENT
    url_scheme = "https"
    url_path = "/probe"
    url_full = "https://t/probe"

    def __init__(self, body: str) -> None:
        self._body = body.encode()
        self.query_params: dict[str, str] = {}
        self.headers = {
            "user-agent": "x/1",
            "accept": "*/*",
            "content-type": "text/plain",
            "content-length": str(len(self._body)),
        }
        self._state = _State()

    def url_replace_scheme(self, scheme: str) -> str:
        return self.url_full

    async def body(self) -> bytes:
        return self._body

    state = property(lambda self: self._state)
    scope = property(lambda self: {})


@pytest.fixture
def manager(monkeypatch: pytest.MonkeyPatch) -> SusPatternsManager:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    return SusPatternsManager(
        SecurityConfig(enable_redis=False, detection_max_scan_seconds=60.0)
    )


def _counting(monkeypatch: pytest.MonkeyPatch, module: object, name: str) -> list[int]:
    calls = [0]
    real: Callable[..., object] | None = getattr(module, name, None)
    if real is None:
        return calls

    def counted(*args: object, **kwargs: object) -> object:
        calls[0] += 1
        return real(*args, **kwargs)

    monkeypatch.setattr(module, name, counted, raising=False)
    return calls


async def _slice_checks_for_a_thousand_rejected_candidates(
    monkeypatch: pytest.MonkeyPatch, row: str
) -> int:
    """Calls of the slice helper while one row judges 1000 candidates, all rejected."""
    monkeypatch.setattr(
        _suspatterns_regex, "_build_regex_threat", lambda *args, **kwargs: None
    )
    real = _suspatterns_regex._yield_once_slice_elapsed
    calls = [0]

    async def counted(slice_start: float, request_scoped: bool) -> float:
        calls[0] += 1
        return await real(slice_start, request_scoped)

    monkeypatch.setattr(_suspatterns_regex, "_yield_once_slice_elapsed", counted)
    pattern = re.compile("a")
    text = "a" * 1000
    if row == "compiler":
        assert (
            await _suspatterns_regex._first_accepted_regex_threat(
                pattern.finditer(text), pattern, "sqli", time.monotonic()
            )
            is None
        )
    else:
        manager = SusPatternsManager(SecurityConfig(enable_redis=False))
        manager._compiler = None
        result = await manager._check_regex_pattern_with_retry(
            pattern, text, CLIENT, time.monotonic(), "sqli", "unknown"
        )
        assert result == (None, False)
    return calls[0]


@pytest.mark.parametrize(
    ("row", "fewest", "most"), [("compiler", 60, 64), ("worker", 3, 4)]
)
async def test_a_dense_row_checks_the_slice_once_per_few_candidates(
    monkeypatch: pytest.MonkeyPatch, row: str, fewest: int, most: int
) -> None:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    calls = await _slice_checks_for_a_thousand_rejected_candidates(monkeypatch, row)
    # one in sixteen candidates on the compiler row and one in 256 judgments on the
    # worker row (one per candidate on 441ad1fb and 3401e14d: 1000, which read the
    # clock 1000 times on a dense body)
    assert fewest <= calls <= most, calls


async def test_a_few_candidates_are_checked_against_the_slice_once_per_sixteen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    pattern = re.compile("a")
    monkeypatch.setattr(
        _suspatterns_regex, "_build_regex_threat", lambda *args, **kwargs: None
    )
    real = _suspatterns_regex._yield_once_slice_elapsed
    calls = [0]

    async def counted(slice_start: float, request_scoped: bool) -> float:
        calls[0] += 1
        return await real(slice_start, request_scoped)

    monkeypatch.setattr(_suspatterns_regex, "_yield_once_slice_elapsed", counted)
    await _suspatterns_regex._first_accepted_regex_threat(
        pattern.finditer("a" * 30), pattern, "sqli", time.monotonic()
    )
    assert calls[0] == 30 // 16, calls[0]


async def test_a_threat_at_the_far_end_of_a_dense_body_is_still_found(
    manager: SusPatternsManager,
) -> None:
    planted = DENSE_25_KB + " ../../../../etc/passwd"
    result = await manager.detect(
        content=planted, ip_address=CLIENT, context="request_body"
    )
    assert result["is_threat"] is True


async def test_the_comment_rewrite_runs_once_per_detect(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _counting(monkeypatch, ContentPreprocessor, "rewrite_sql_comments_as_v440")
    first = await manager.detect(
        content="hello -- world", ip_address=CLIENT, context="request_body"
    )
    assert calls[0] == 1, calls[0]
    second = await manager.detect(
        content="1 UNION SELECT password FROM users -- x",
        ip_address=CLIENT,
        context="request_body",
    )
    assert calls[0] == 2, calls[0]
    assert (first["is_threat"], second["is_threat"]) == (False, True)


async def test_a_dense_request_runs_the_comment_rewrite_once_per_scanned_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    config = SecurityConfig(enable_redis=False)
    detects = _counting(monkeypatch, SusPatternsManager, "detect")
    rewrites = _counting(
        monkeypatch, ContentPreprocessor, "rewrite_sql_comments_as_v440"
    )
    await detect_penetration_attempt(_Request(DENSE_25_KB[: 5 * 1024]), config)
    assert detects[0] > 0
    assert rewrites[0] <= detects[0], (rewrites[0], detects[0])


async def test_a_value_without_a_backslash_and_a_tilde_does_not_reach_the_backup_check(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    in_applicable = _counting(
        monkeypatch, _suspatterns_applicable, "backup_tilde_raw_view_applies"
    )
    in_views = _counting(monkeypatch, views_module, "backup_tilde_raw_view_applies")
    for value in (DENSE_25_KB[:2048], "a\\b", "a~b", "plain value"):
        await manager.detect(content=value, ip_address=CLIENT, context="request_body")
    assert in_applicable[0] + in_views[0] == 0, (in_applicable, in_views)


BACKUP_VALUES = [
    "\\100.64.0.1~",
    "x\\100.64.0.1~",
    "#100.64.0.1~",
    "\\100.64.0.1%7E",
    "%5C100.64.0.1~",
    "%5c100.64.0.1%7e",
    "/100.64.0.1~",
    "\\a b~",
    "a\\--b~",
    "\\a.php~",
    "no marker",
    "",
]


@pytest.mark.parametrize("value", BACKUP_VALUES)
def test_the_cheap_guard_is_a_necessary_condition_of_the_backup_check(
    value: str,
) -> None:
    if _suspatterns_applicable.backup_tilde_raw_view_applies(value):
        assert "\\" in value
        assert "~" in value


async def test_the_raw_view_pass_runs_the_backup_row_only_where_it_applies(
    manager: SusPatternsManager,
) -> None:
    real = SusPatternsManager._check_regex_patterns
    applies = _suspatterns_applicable.backup_tilde_raw_view_applies
    for value in BACKUP_VALUES:
        with patch.object(
            SusPatternsManager, "_check_regex_patterns", autospec=True, side_effect=real
        ) as spy:
            await manager.detect(
                content=value, ip_address=CLIENT, context="request_body"
            )
        # only the raw view's pass sets nul_tail_rows
        modes = [
            call.kwargs["raw_view_only"]
            for call in spy.call_args_list
            if "nul_tail_rows" in call.kwargs
        ]
        expected = _suspatterns_applicable.BACKUP_TILDE_RAW_VIEW
        assert (expected in modes) is applies(value), (value, modes)


@pytest.mark.parametrize(
    ("value", "passes"),
    [
        ("#100.64.0.1~", 1),
        ("x #100.64.0.1~ y", 0),
        (" 10.0.0.1? #100.64.0.1~ 10.0.0.1? " * 40, 0),
        ("# a comment without the row's character", 0),
    ],
    ids=["whole-value", "spaced", "dense", "no-tilde"],
)
async def test_the_backup_row_reads_the_v440_view_only_where_it_can_match(
    manager: SusPatternsManager, value: str, passes: int
) -> None:
    real = SusPatternsManager._check_regex_patterns
    with patch.object(
        SusPatternsManager, "_check_regex_patterns", autospec=True, side_effect=real
    ) as spy:
        await manager.detect(content=value, ip_address=CLIENT, context="request_body")
    # the raw view's pass sets nul_tail_rows; the v440 view's pass does not
    view_passes = [
        call
        for call in spy.call_args_list
        if call.kwargs.get("raw_view_only")
        == _suspatterns_applicable.BACKUP_TILDE_RAW_VIEW
        and "nul_tail_rows" not in call.kwargs
    ]
    assert len(view_passes) == passes, (value[:40], len(view_passes))


async def test_a_dense_detect_without_a_finding_makes_no_view_merge_or_drop_call(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Row 6.1263's cost is paid only where its trigger is in the input: a view that
    found nothing is not merged (441ad1fb merged each view; 3c27a14a added a third)."""
    merges = _counting(monkeypatch, handler_module, "_merge_raw_view_results")
    drops = _counting(monkeypatch, handler_module, "_drop_view_duplicate_threats")
    dropped_checks = _counting(
        monkeypatch, SusPatternsManager, "_check_comment_dropped_view_patterns"
    )
    tilde_checks = _counting(
        monkeypatch, SusPatternsManager, "_check_backup_tilde_in_view"
    )
    result = await manager.detect(
        content=DENSE_25_KB, ip_address=CLIENT, context="request_body"
    )
    assert not result["is_threat"]
    # one view of this body holds a sub-threshold finding: one merge, one drop
    assert (merges[0], drops[0], dropped_checks[0], tilde_checks[0]) == (1, 0, 0, 0)


async def test_a_dense_penetration_request_calls_the_slice_helper_below_441ad1fb(
    manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The penetration route on a dense 5 KB body: fewer calls than 441ad1fb's 1400
    (3c27a14a: 498; head: 437 with the harness-free request)."""
    calls = _counting(monkeypatch, _suspatterns_regex, "_yield_once_slice_elapsed")
    config = SecurityConfig(enable_redis=False, detection_max_scan_seconds=60.0)
    await detect_penetration_attempt(_Request(DENSE_25_KB[: 5 * 1024]), config)
    assert calls[0] <= 450, calls[0]


def test_the_raw_view_decision_is_the_pass_flag_and_the_backup_check() -> None:
    applies = _suspatterns_applicable.backup_tilde_raw_view_applies
    for value in BACKUP_VALUES:
        assert _suspatterns_applicable.backup_tilde_raw_view_for(
            True, value
        ) is applies(value)
        assert _suspatterns_applicable.backup_tilde_raw_view_for(False, value) is False
        assert _suspatterns_applicable.backup_tilde_raw_view_for(None, value) is False
