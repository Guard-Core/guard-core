"""Pins of the two-segment fast path of the plan and its neighbours: every accepted
pattern gives the whole-header `re.search` verdict on headers where the first segment
occurs in several X-free runs, a failed run must be skipped and a later one must still
be tried, and the headers carry stops above U+007F in both encodings of the plan."""

import re

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import user_agent_plan
from guard_core.sync._utils.user_agent_chain import parse_pattern
from guard_core.sync._utils.user_agent_plan import plan_set_of
from guard_core.sync.detection_engine.compiler import PatternCompiler
from guard_core.sync.utils import is_user_agent_allowed
from tests.user_agent_cost_cells import ADVERSARIAL_FORMS

PAIRS = [
    "bot.*zz",
    "bot[^/]*x",
    "bot[^&]*zz",
    "bot[^€]*x",
    "bot[^é]*x",
    "bot[^İ]*x",
    "(?s)bot.*zz",
    "^bot.*zz",
    "bot.*zz$",
    "^bot[^/]*x$",
    "bot.*(zz|yy)",
    "bot.*z{1,3}$",
]
RUNS = ["bot", "bot/", "bot&", "bot\n", "bot€", "botéx", "botİ", "x", "zz", "yy"]
HEADERS = [
    "bot/x",
    "bot/bot/bot/x",
    "bot/bot/botx",
    "bot&bot&botzz",
    "bot\nbot zz",
    "bot\nbotzz\nx",
    "bot€bot€botx",
    "botébotxx",
    "botİbotİbotx",
    "bot€bot/€x",
    "x/bot",
    "bot",
    "botyy",
    "botzzz",
    "bot/zz",
    "kbotzz",
]


def _config(pattern: str) -> SyncSecurityConfig:
    return SyncSecurityConfig(enable_redis=False, blocked_user_agents=[pattern])


def _headers() -> list[str]:
    runs = [a + b + c for a in RUNS for b in RUNS for c in RUNS]
    return HEADERS + [h for h in runs if len(h) <= 14][::7]


@pytest.mark.parametrize("pattern", PAIRS)
def test_a_pair_gives_the_whole_header_search_verdict(pattern: str) -> None:
    config = _config(pattern)
    reference = re.compile(pattern.replace("$", r"\Z"), re.IGNORECASE | re.ASCII)
    headers = _headers()

    for header in headers:
        want = reference.search(header) is not None
        assert (not is_user_agent_allowed(header, config)) is want, header
    assert any(reference.search(h) for h in headers)
    assert not all(reference.search(h) for h in headers)


@pytest.mark.parametrize(
    ("pattern", "header", "verdict"),
    [
        ("(?s)abc.*def.*ghi", "abc\ndef\nghi", True),
        ("(?s)abc.*def.*ghi", "abc\nghi\ndef", False),
        ("abc.*def.*ghi", "abc\ndef ghi", False),
        ("abc.*def.*ghi", "abc def\nghi", False),
        ("abc.*def.*ghi", "abc\nabc def ghi", True),
    ],
)
def test_a_chain_of_three_gives_the_whole_header_search_verdict(
    pattern: str, header: str, verdict: bool
) -> None:
    assert (not is_user_agent_allowed(header, _config(pattern))) is verdict
    assert (re.search(pattern, header, re.IGNORECASE | re.ASCII) is not None) is verdict


def test_a_plan_set_answers_each_encoding_with_its_own_entries() -> None:
    plans = plan_set_of(["bot.*zz", "curl/[0-9]"])

    assert plans.entries_for(False) is plans.latin1
    assert plans.entries_for(True) is plans.entries_for(True)
    assert plans.entries_for(True) is not plans.latin1
    assert [pattern for pattern, _ in plans.entries_for(True)] == [
        "bot.*zz",
        "curl/[0-9]",
    ]


@pytest.mark.parametrize("form", list(ADVERSARIAL_FORMS.values()) + ["^bot[^/]*x$"])
@pytest.mark.parametrize("utf8", [False, True])
def test_the_regex_of_a_pair_passes_the_engines_own_redos_validator(
    form: str, utf8: bool
) -> None:
    chain = parse_pattern(form.replace("{name}", "bot"))[0]
    whole = user_agent_plan._whole_of(chain, utf8)
    assert whole is not None

    safe, reason = PatternCompiler().validate_pattern_safety(
        whole.pattern.decode("ascii"), max_content_length=512, flags=0
    )

    assert safe, reason
