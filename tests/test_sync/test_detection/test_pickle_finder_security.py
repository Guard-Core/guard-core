import bisect
import itertools
import random
import re
import tracemalloc
from collections.abc import Iterator

import pytest

from guard_core.sync.handlers._suspatterns_matchers import (
    _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE,
    _PICKLE_GLOBAL_NEWLINE_RE,
    _PICKLE_GLOBAL_NON_MODULE_CHAR_RE,
    _pickle_global_chain_start,
    _pickle_global_generic_finditer,
    _pickle_global_run_start,
)


@pytest.mark.parametrize(
    "module", ["cfoo.1cbar", "cfoo..cbar", "cfoo.cbar", "cK", "cİ", "cſ"]
)
@pytest.mark.parametrize("name", ["run", "K", "İ", "ſ"])
def test_pickle_finder_preserves_candidates_after_bad_segments(
    module: str, name: str
) -> None:
    text = f"{module}\n{name}\nR"
    compiled = _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE
    expected = [(m.span(), m.groups()) for m in compiled.finditer(text)]
    assert expected
    assert [
        (m.span(), m.groups()) for m in _pickle_global_generic_finditer(text, compiled)
    ] == expected


def test_pickle_finder_differential_module_grammar() -> None:
    rng = random.Random(9303)
    compiled = _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE
    atoms = ["c", "C", "x", "1", ".", "..", "_", "K", "İ", "ſ", " "]
    cases = ["".join(row) + "\nrun\nR" for row in itertools.product(atoms, repeat=3)]
    cases.extend(
        "".join(rng.choices(atoms, k=rng.randrange(1, 40))) + "\nrun\nR"
        for _ in range(2000)
    )
    for text in cases:
        expected = [(m.span(), m.groups()) for m in compiled.finditer(text)]
        actual = [
            (m.span(), m.groups())
            for m in _pickle_global_generic_finditer(text, compiled)
        ]
        assert actual == expected, (text, actual, expected)


_PICKLE_GLOBAL_IDENT_FULL = re.compile(
    r"\A[A-Za-z_][A-Za-z0-9_]{0,100}\Z", re.IGNORECASE
)
_DIFFERENTIAL_ALPHABET = "cC\n\r ._aZ09-:/(\t\u212a\u017f\u0131\u0130"


def _run_start_from_position_lists(
    non_module_positions: list[int], nl1: int, floor: int
) -> int:
    idx = bisect.bisect_left(non_module_positions, nl1)
    return max(floor, non_module_positions[idx - 1] + 1) if idx > 0 else floor


def _finditer_from_position_lists(
    text: str, compiled: re.Pattern
) -> Iterator[re.Match]:
    newline_positions = [m.start() for m in _PICKLE_GLOBAL_NEWLINE_RE.finditer(text)]
    non_module_positions = [
        m.start() for m in _PICKLE_GLOBAL_NON_MODULE_CHAR_RE.finditer(text)
    ]
    last_end = 0
    for nl1, nl2 in zip(newline_positions, newline_positions[1:], strict=False):
        if nl1 < last_end:
            continue
        if _PICKLE_GLOBAL_IDENT_FULL.match(text[nl1 + 1 : nl2]) is None:
            continue
        run_start = _run_start_from_position_lists(non_module_positions, nl1, last_end)
        start = _pickle_global_chain_start(text, nl1, run_start)
        if start is None:
            continue
        match = compiled.match(text, start)
        if match is not None:
            yield match
            last_end = match.end()


def test_pickle_finder_matches_the_position_list_finder_on_20000_texts() -> None:
    rng = random.Random(6381)
    compiled = _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE
    for _ in range(20000):
        text = "".join(
            rng.choices(_DIFFERENTIAL_ALPHABET, k=rng.choice((0, 8, 40, 300, 4096)))
        )
        expected = [
            (m.span(), m.groups())
            for m in _finditer_from_position_lists(text, compiled)
        ]
        actual = [
            (m.span(), m.groups())
            for m in _pickle_global_generic_finditer(text, compiled)
        ]
        assert actual == expected, text


def test_pickle_finder_peak_memory_holds_no_per_position_list() -> None:
    text = ("c" + "a" * 22 + "-\n") * 2000
    compiled = _DESERIALIZATION_PICKLE_GLOBAL_GENERIC_COMPILED_RE
    assert len(text) == 50000
    list(_pickle_global_generic_finditer(text, compiled))
    tracemalloc.start()
    try:
        list(_pickle_global_generic_finditer(text, compiled))
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 16 * 1024, peak


def test_pickle_run_start_matches_the_position_lists_for_every_newline() -> None:
    rng = random.Random(6382)
    for _ in range(5000):
        text = "".join(rng.choices(_DIFFERENTIAL_ALPHABET, k=rng.randrange(0, 300)))
        non_module_positions = [
            m.start() for m in _PICKLE_GLOBAL_NON_MODULE_CHAR_RE.finditer(text)
        ]
        for newline in _PICKLE_GLOBAL_NEWLINE_RE.finditer(text):
            nl1 = newline.start()
            floor = rng.randrange(0, nl1 + 1)
            assert _pickle_global_run_start(text, nl1, floor) == (
                _run_start_from_position_lists(non_module_positions, nl1, floor)
            ), (text, nl1, floor)
