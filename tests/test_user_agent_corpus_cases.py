"""The blocked_user_agents conformance suite holds the refusal of a pattern that
matches every user agent and the acceptance of a one-character repeat with a minimum
of 1, so a port that skips either rule fails conformance. The values are the
reference engine's, written by the generator."""

import json
from pathlib import Path

import pytest

_SUITE = (
    Path(__file__).resolve().parent.parent
    / "specs"
    / "fixtures"
    / "cases"
    / "blocked_user_agents.json"
)
REFUSED = "blocked_user_agents.unsupported_syntax"
MATCH_EVERY = ["^", "$", r"\A", r"\Z", "^|$", "^.*", ".*$"]
REPEATS = ["bot.*z{1,3}", "bot.*x{2,4}", "^bot.*z{1,2}"]


def _cases() -> list[dict]:
    cases: list[dict] = json.loads(_SUITE.read_text(encoding="utf-8"))["cases"]
    return cases


def _accept(pattern: str) -> dict:
    found = [
        c
        for c in _cases()
        if c["input"]["op"] == "accept" and c["input"]["pattern"] == pattern
    ]
    assert len(found) == 1, pattern
    expected: dict = found[0]["expected"]
    return expected


@pytest.mark.parametrize("pattern", MATCH_EVERY + ["bot.*z{0,3}", "[ab]{1,2}"])
def test_a_refused_pattern_has_its_case(pattern: str) -> None:
    assert _accept(pattern) == {"accepted": False, "kind": REFUSED}


@pytest.mark.parametrize("pattern", REPEATS + ["^$"])
def test_an_accepted_pattern_has_its_case(pattern: str) -> None:
    assert _accept(pattern) == {"accepted": True, "kind": None}


@pytest.mark.parametrize("pattern", REPEATS)
def test_a_repeat_with_a_minimum_of_one_has_a_blocked_and_an_allowed_verdict(
    pattern: str,
) -> None:
    verdicts = {
        c["expected"]["blocked"]
        for c in _cases()
        if c["input"]["op"] == "verdict" and c["input"]["pattern"] == pattern
    }

    assert verdicts == {True, False}
