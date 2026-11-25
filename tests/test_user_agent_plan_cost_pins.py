"""Cost pins of the user-agent plan, one test per cell of the cost model.

Bar (D-341, D-351): the per-request cost is at or below v4.4.0 in every cell. Inside
this package that bar is a pin: the plan's Python opcode count of one steady-state
request is at most v4.4.0's, never a timing.

Derivation of V440: the real v4.4.0 `_user_agent_matches_blocked_pattern` (the v4.4.0
tree on PYTHONPATH, provenance printed) was driven with `tests/user_agent_cost_cells.py`
(`opcode_count`: one warm-up call, `gc.collect()`, collection held off, `sys.settrace`
with `f_trace_opcodes`, a call of the coroutine that never suspends). v4.4.0's count
depends on the number of patterns only, because its work per header is a C regex search
on the first 512 characters: the same count came out for every header shape. Measured
2026-11-18 on CPython 3.10.22, 3.14.3 and 3.15.0. A version without a measured row
(3.11 to 3.13) is held to the largest measured row, the weakest bar, never skipped.
The count excludes C work (find, search); the cells that include it (b3_bytes.py
against v4.4.0) are owed on the landing head.
"""

import sys

import pytest

from guard_core._utils.detection_scan import _user_agent_matches_blocked_pattern
from guard_core._utils.user_agent_plan import build_plan_set, refusal_of
from tests.user_agent_cost_cells import (
    ANCHORED_WORST,
    ANCHORED_WORST_HEADER,
    NAMES,
    cells,
    headers_of,
    opcode_count,
    patterns_of,
)

V440 = {
    (3, 10): {0: 87, 1: 193, 10: 1147, 50: 5387},
    (3, 14): {0: 74, 1: 181, 10: 1144, 50: 5424},
    (3, 15): {0: 74, 1: 182, 10: 1154, 50: 5474},
}


def _v440_row() -> dict[int, int]:
    known = V440.get(sys.version_info[:2])
    if known is not None:
        return known
    return {n: max(row[n] for row in V440.values()) for n in (0, 1, 10, 50)}


@pytest.mark.parametrize(
    ("cell", "patterns", "header"),
    [c for c in cells() if not c[0].startswith("anchored")],
    ids=[c[0] for c in cells() if not c[0].startswith("anchored")],
)
async def test_the_request_cell_is_at_or_below_v440(
    cell: str, patterns: list[str], header: str
) -> None:
    ours = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, patterns))

    assert ours <= _v440_row()[len(patterns)], (cell, ours)


@pytest.mark.parametrize(("repeat", "twin"), [("z{1,3}", "z"), ("x{2,4}", "xx")])
@pytest.mark.parametrize("count", [1, 10, 50])
@pytest.mark.parametrize("shape", list(headers_of(512)))
async def test_a_repeat_of_one_character_as_the_last_segment_costs_its_twin(
    repeat: str, twin: str, count: int, shape: str
) -> None:
    # The twin spells the repeat's required characters as a plain literal, a form the
    # syntax accepted before the repeat was; the two plans differ only in the final
    # segment's pattern, so the Python opcodes of a request are equal.
    patterns = [f"{name}.*{repeat}" for name in NAMES[:count]]
    twins = [f"{name}.*{twin}" for name in NAMES[:count]]
    header = headers_of(512)[shape]

    ours = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, patterns))
    theirs = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, twins))

    assert all(refusal_of(p) is None for p in patterns + twins)
    assert ours <= theirs, (shape, ours, theirs)


async def test_the_worst_accepted_anchored_pattern_at_maxlen_is_at_or_below_v440() -> (
    None
):
    ours = opcode_count(
        lambda: _user_agent_matches_blocked_pattern(
            ANCHORED_WORST_HEADER, [ANCHORED_WORST]
        )
    )

    assert ours <= _v440_row()[1]


def test_every_v440_cell_is_covered() -> None:
    sizes = {len(patterns) for _, patterns, _ in cells()}

    assert sizes == {0, 1, 10, 50}
    assert len(NAMES) == 50
    assert len(patterns_of(50)) == 50


def test_the_worst_accepted_pattern_parses_in_a_bounded_number_of_opcodes() -> None:
    assert opcode_count(lambda: refusal_of(ANCHORED_WORST)) <= 5500
    assert opcode_count(lambda: build_plan_set((ANCHORED_WORST,))) <= 8000


def test_the_1200_part_pattern_costs_what_the_170_part_one_does() -> None:
    pattern = "a.*" * 1200

    assert refusal_of(pattern) is not None
    assert opcode_count(lambda: refusal_of(pattern)) == opcode_count(
        lambda: refusal_of("a.*" * 170)
    )
    assert opcode_count(lambda: refusal_of(pattern)) <= 3000


def test_a_list_of_1000_patterns_parses_in_a_bounded_number_of_opcodes() -> None:
    patterns = [f"bot{i}/[0-9]{{1,3}}" for i in range(1000)]

    assert opcode_count(lambda: [refusal_of(p) for p in patterns]) <= 5_000_000


def test_a_chain_at_the_segment_cap_parses_in_a_bounded_number_of_opcodes() -> None:
    pattern = ".*".join(["abcd[0-9]{3}"] * 6)
    assert refusal_of(pattern) is None

    assert opcode_count(lambda: refusal_of(pattern)) <= 30_000
