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

from guard_core._utils import user_agent_plan
from guard_core._utils.detection_scan import _user_agent_matches_blocked_pattern
from guard_core._utils.user_agent_plan import build_plan_set, refusal_of
from tests.user_agent_cost_cells import (
    ANCHORED_WORST,
    ANCHORED_WORST_HEADER,
    JOINER_COUNTS,
    JOINER_FORMS,
    MINIMAL_ADVERSARIAL,
    NAMES,
    adversarial_cells,
    cells,
    chars_handed_to_re,
    headers_of,
    joiner_patterns_of,
    opcode_count,
    patterns_of,
)
from tests.user_agent_v440_cells import V440_CHARS, V440_OPCODES

V440 = {
    (3, 10): {0: 87, 1: 193, 10: 1147, 50: 5387},
    (3, 14): {0: 74, 1: 181, 10: 1144, 50: 5424},
    (3, 15): {0: 74, 1: 182, 10: 1154, 50: 5474},
}

# v4.4.0's count on the joiner forms of user_agent_cost_cells.JOINER_FORMS, measured
# the same way on the exact pattern lists and headers (headers_of(512), one tuple entry
# per shape in its order): `_user_agent_matches_blocked_pattern` of the v4.4.0 tree
# (provenance printed), each cell in its own fresh process with PYTHONHASHSEED=0, two
# processes per cell, the same count in both. v4.4.0's validator refused `.*zz`-like
# forms with a joiner it could not prove linear; they were measured through the
# function directly. A version without a row is held to the largest measured count.
V440_JOINER = {
    (3, 10): {
        ("{name}.*zz", 1): (204, 205, 204, 204),
        ("{name}.*zz", 10): (204, 1159, 204, 204),
        ("{name}.*zz", 50): (204, 5399, 204, 204),
        ("{name}.*z{1,3}", 1): (204, 205, 204, 204),
        ("{name}.*z{1,3}", 10): (204, 1159, 204, 204),
        ("{name}.*z{1,3}", 50): (204, 5399, 204, 204),
        ("{name}.*crawler", 1): (205, 205, 205, 205),
        ("{name}.*crawler", 10): (1159, 1159, 1159, 1159),
        ("{name}.*crawler", 50): (5399, 5399, 5399, 5399),
        ("{name}/[0-9]{1,3}", 1): (205, 205, 205, 205),
        ("{name}/[0-9]{1,3}", 10): (1159, 1159, 1159, 1159),
        ("{name}/[0-9]{1,3}", 50): (5399, 5399, 5399, 5399),
        ("{name}[^/]*x", 1): (205, 205, 205, 205),
        ("{name}[^/]*x", 10): (1159, 1159, 1159, 1159),
        ("{name}[^/]*x", 50): (5399, 5399, 5399, 5399),
    },
    (3, 15): {
        ("{name}.*zz", 1): (193, 195, 193, 193),
        ("{name}.*zz", 10): (193, 1167, 193, 193),
        ("{name}.*zz", 50): (193, 5487, 193, 193),
        ("{name}.*z{1,3}", 1): (193, 195, 193, 193),
        ("{name}.*z{1,3}", 10): (193, 1167, 193, 193),
        ("{name}.*z{1,3}", 50): (193, 5487, 193, 193),
        ("{name}.*crawler", 1): (195, 195, 195, 195),
        ("{name}.*crawler", 10): (1167, 1167, 1167, 1167),
        ("{name}.*crawler", 50): (5487, 5487, 5487, 5487),
        ("{name}/[0-9]{1,3}", 1): (195, 195, 195, 195),
        ("{name}/[0-9]{1,3}", 10): (1167, 1167, 1167, 1167),
        ("{name}/[0-9]{1,3}", 50): (5487, 5487, 5487, 5487),
        ("{name}[^/]*x", 1): (195, 195, 195, 195),
        ("{name}[^/]*x", 10): (1167, 1167, 1167, 1167),
        ("{name}[^/]*x", 50): (5487, 5487, 5487, 5487),
    },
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


def _joiner_bar(form: str, count: int, shape: str) -> int:
    index = list(headers_of(512)).index(shape)
    known = V440_JOINER.get(sys.version_info[:2])
    if known is not None:
        return known[(form, count)][index]
    return max(row[(form, count)][index] for row in V440_JOINER.values())


@pytest.mark.parametrize("shape", list(headers_of(512)))
@pytest.mark.parametrize("count", JOINER_COUNTS)
@pytest.mark.parametrize("form", JOINER_FORMS)
async def test_a_joiner_chain_cell_is_at_or_below_v440(
    form: str, count: int, shape: str
) -> None:
    patterns = joiner_patterns_of(form, count)
    header = headers_of(512)[shape]

    assert all(refusal_of(p) is None for p in patterns)
    ours = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, patterns))

    assert ours <= _joiner_bar(form, count, shape), (form, count, shape, ours)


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


def _v440_opcodes(key: tuple[str, str, int, str]) -> int:
    known = V440_OPCODES.get(sys.version_info[:2])
    if known is not None:
        return known[key]
    return max(row[key] for row in V440_OPCODES.values())


def _handed_to_re(header: str, patterns: list[str]) -> int:
    return chars_handed_to_re(
        lambda: _user_agent_matches_blocked_pattern(header, patterns),
        [user_agent_plan],
        user_agent_plan._plan_sets.clear,
    )


V440_MINIMAL = {(3, 10): 206, (3, 15): 196}
_ADVERSARIAL = adversarial_cells()


@pytest.mark.parametrize(
    ("form", "count", "kind", "patterns", "header"),
    _ADVERSARIAL,
    ids=[f"{c[0]}-{c[1]}-{c[2]}" for c in _ADVERSARIAL],
)
async def test_an_adversarial_joiner_cell_is_at_or_below_v440(
    form: str, count: int, kind: str, patterns: list[str], header: str
) -> None:
    key = ("adv", form, count, kind)
    ours = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, patterns))

    assert ours <= _v440_opcodes(key), (key, ours)
    assert _handed_to_re(header, patterns) <= V440_CHARS[key], key


async def test_the_minimal_adversarial_cell_is_at_or_below_v440() -> None:
    # `bot[^/]*zz` on ("zz " + "bot/" * 200)[:512]: v4.4.0 measured as the cells above
    # (3.10 206, 3.15 196, 512 characters handed to re); 5700 and 97540 before
    pattern, header = MINIMAL_ADVERSARIAL
    bar = V440_MINIMAL.get(sys.version_info[:2], max(V440_MINIMAL.values()))

    ours = opcode_count(lambda: _user_agent_matches_blocked_pattern(header, [pattern]))

    assert ours <= bar
    assert _handed_to_re(header, [pattern]) <= 512


@pytest.mark.parametrize("shape", list(headers_of(512)))
@pytest.mark.parametrize("count", JOINER_COUNTS)
@pytest.mark.parametrize("form", JOINER_FORMS)
async def test_a_joiner_chain_cell_hands_re_no_more_than_v440(
    form: str, count: int, shape: str
) -> None:
    patterns = joiner_patterns_of(form, count)
    header = headers_of(512)[shape]
    # v4.4.0 hands characters, this plan octets (the cap's unit): a header with
    # characters above U+00FF is longer in octets than in characters, by that ratio
    octets = len(user_agent_plan.user_agent_octets(header)[0])
    bar = V440_CHARS[("r1", form, count, shape)] * octets // len(header)

    ours = _handed_to_re(header, patterns)

    assert ours <= bar, ours
