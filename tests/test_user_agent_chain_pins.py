"""Pins of the accepted blocked_user_agents syntax: every accepted pattern gives the
whole-header `re.search` verdict (ASCII folding, `$` is the real end), every refused
one the named kind. The cases are the self-attack list, the design's own pins, the
WP851 failure inventory and the 6.1154 to 6.1228 row cases."""

import logging
import random
import re

import pytest
from pydantic import ValidationError

from guard_core.models import SecurityConfig
from guard_core.utils import is_user_agent_allowed

KIND_UNSUPPORTED_SYNTAX = "blocked_user_agents.unsupported_syntax"


def _config(pattern: str) -> SecurityConfig:
    return SecurityConfig(enable_redis=False, blocked_user_agents=[pattern])


async def blocked(pattern: str, header: str) -> bool:
    return not await is_user_agent_allowed(header, _config(pattern))


def refusal_of(pattern: str) -> ValidationError | None:
    try:
        _config(pattern)
    except ValidationError as refused:
        return refused
    return None


def whole_header(pattern: str, header: str, flags: int = 0) -> bool:
    spelled = pattern.replace("$", r"\Z")
    return re.search(spelled, header, re.IGNORECASE | re.ASCII | flags) is not None


@pytest.mark.parametrize(
    ("pattern", "header", "verdict"),
    [
        ("kube/[0-9]", "Kube/1.0", False),
        ("bi", "BİT/1", False),
        ("àbot", "Àbot/1", False),
        ("àbot", "àbot/1", True),
        ("àbot", "àbot/1 €", True),
        (r"\x41bc", "ABC", True),
        (r"\x41bc", "abc", True),
        (r"bot\Z", "bot", True),
        (r"bot\Z", "bots", False),
        ("^a|b$", "axyz", True),
        ("^a|b$", "xyzb", True),
        ("^a|b$", "xyz", False),
        ("^-$", "-", True),
        ("^-$", "-" * 2000, False),
        ("^$", "", True),
        ("^$", "x", False),
        ("a[^&]*&b$", "a&bc", False),
        ("a[^&]*&b$", "a&b", True),
        (r"/search\?q=[^&]*&debug=1", "/search?q=x&debug=1", True),
        (r"/search\?q=[^&]*&debug=1", "/search?q=x&y&debug=1", False),
        (r"/search\?.*(<|%3[cC])", "/search?q=%3C", True),
        (r"/search\?q=[^&]*(<|%3[cC])", "/search?q=a%3cb", True),
        (r"/search\?q=[^&]*(<|%3[cC])", "/search?q=a&b=%3c", False),
        ("a.*b", "a\rb", True),
        ("a.*b", "a\x85b", True),
        ("a.*b", "a\nb", False),
        ("(?s)a.*b", "a\nb", True),
        ("bot$", "bot\n", False),
        ("a.b", "aéb €", True),
        ("x.{2}y", "x€€y", True),
        ("x.{2}y", "x€y", False),
        ("x[^&]{2}y", "x€€y", True),
        ("a[^&]*€$", "a€", True),
        ("a[^&]*€$", "a€b", False),
        ("àbot/1", "àbot/1 €", True),
        ("àbot/1", "Àbot/1 €", False),
        ("a.b", "a\U0001f600b", True),
        ("a.{1}b", "a\U0001f600b", True),
        ("a.{2}b", "a\U0001f600b", False),
        (".*crawler.*", "Mozilla Crawler/1", True),
        ("[àé]bot", "àbot/1", True),
        ("[àé]bot", "àbot/1 €", True),
        ("[àé]bot", "ÀBOT", False),
        ("[^é]x", "éx", False),
        ("[^é]x", "€x", True),
        ("^[à-ÿ]{2}", "àÿ", True),
        ("^[à-ÿ]{2}", "àÿ€", True),
        ("^[à-ÿ]{2}", "à€", False),
        ("^[€-₿]$", "₿", True),
        ("[€-₿]x", "a₿x", True),
        ("[€-₿]x", "a\u20abx", False),
        ("[A-z]x", "_x", True),
        ("[\U0001f600-\U0001f64f]x", "\U0001f601x", True),
        ("a[^€]*b", "a€b", False),
        ("a[^€]*b", "axxb", True),
        ("curl|wget", "WGET/1.2", True),
        (r"bot/\d{1,3}", "BOT/42", True),
        (r"bot/\d{1,3}", "bot/٣", False),
        (r"bot.*crawler", "x\nbot" + "q" * 400 + "crawler", True),
        ("bot.*z{1,3}", "bot z", True),
        ("bot.*z{1,3}", "botzzzz", True),
        ("bot.*z{1,3}", "bot", False),
        ("bot.*z{1,3}", "zbot", False),
        ("bot.*x{2,4}", "bot xx", True),
        ("bot.*x{2,4}", "bot x", False),
        ("bot.*x{2,4}", "bot xxxxxx", True),
        ("bot.*x{2,4}", "xx bot", False),
        ("bot.*z{2,4}$", "bot zzz", True),
        ("bot.*z{2,4}$", "bot zzzy", False),
        ("^bot.*z{1,2}", "bot-z", True),
        ("^bot.*z{1,2}", "a bot-z", False),
        ("bot.*Z{1,3}", "bot z", True),
        ("bot.*zz{0,2}", "bot", False),
        ("bot.*zz{0,2}", "bot zz", True),
        ("//[^/]*x", "///x", True),
        ("&&[^&]*y", "&&&y", True),
        ("//[^/]*x", "//ax", True),
        ("&&[^&]*y", "&&&&y", True),
    ],
)
async def test_the_verdict_is_the_whole_header_verdict(
    pattern: str, header: str, verdict: bool
) -> None:
    assert await blocked(pattern, header) is verdict
    if "à" not in pattern or "À" not in header:
        assert whole_header(pattern, header) is verdict or "\n" in header


@pytest.mark.parametrize(
    "pattern",
    [
        r"\w{0,8}" * 5 + "!",
        "a+b",
        "a*b",
        r"(a+)+$",
        r"(?:a|aa)+$",
        r"(a|aa)+",
        r"a(?=b)",
        r"a(?<!b)",
        r"(a)\1",
        r"\bbot\b",
        r"(?i:a)b",
        r"x(?-i:[^X]*)z",
        r"(?s:x.*)y",
        r"(?m)a",
        r"a{2,}",
        r"a{9}",
        r"a{1,9}",
        r"a{3,2}",
        r"bot*?x",
        r"(a|b)(c|d)",
        r"a.*ab[0-9]{1,3}.*c",
        r"ab[^&]*.*cd",
        r"a^b",
        r"a$b",
        r"(((a)))",
        "",
        r".*",
        r"^.*$",
        r"bot.*z{0,3}",
        r"bot.*[ab]{1,2}",
        r"bot.*[ab]{0,2}",
        r"[ab]{1,2}",
        r"^",
        r"$",
        r"\A",
        r"\Z",
        r"^^",
        r"$$",
        r"^()",
        r"^|$",
        r"^.*",
        r".*$",
        r"[ab]+x",
        r"a" + r".*a" * 6,
        "a.*" * 1200,
        "(" * 5000,
    ],
)
def test_a_refused_pattern_names_its_kind_and_a_nearest_form(pattern: str) -> None:
    refused = refusal_of(pattern)

    assert refused is not None
    assert KIND_UNSUPPORTED_SYNTAX in str(refused)
    assert "Nearest accepted form" in str(refused)


@pytest.mark.parametrize(
    "pattern",
    [
        "curl",
        "BadBot",
        r".*crawler.*",
        r"curl.*",
        r"Python-urllib.*",
        r"bot/\d{1,3}\.\d{1,3}",
        r"a[^&]{0,8}b",
        r"^curl/",
        r"curl$",
        r"^(a|b)c$",
        r"\x41bc",
        r"a\.b",
        "[àé]bot",
        "^[à-ÿ]{2}",
        "[^é]x",
        "[€-₿]x",
        r"[a-z]{2}-[0-9]{3}x",
        "x" + ".*x" * 5,
        r"(?is)a.*b",
        r"(?i)bot",
        "^$",
        r"\A\Z",
        "^bot",
        "bot$",
        "x{0,8}bot",
        "bot.*z{1,3}",
        "bot.*x{2,4}",
        "z{1,3}",
        "bot.*zz{0,2}",
    ],
)
def test_an_accepted_pattern_has_no_refusal(pattern: str) -> None:
    assert refusal_of(pattern) is None


def test_the_1200_part_pattern_raises_nothing_and_is_refused_before_recursion() -> None:
    pattern = ".*".join(["ab"] * 1200)

    refused = refusal_of(pattern)

    assert refused is not None
    assert KIND_UNSUPPORTED_SYNTAX in str(refused)


def test_the_segment_cap_accepts_six_segments_and_refuses_seven() -> None:
    assert refusal_of(".*".join(["ab"] * 6)) is None
    assert refusal_of(".*".join(["ab"] * 7)) is not None


@pytest.mark.parametrize("length", [511, 512, 513])
async def test_the_repeat_and_product_caps_keep_every_segment_bounded(
    length: int,
) -> None:
    pattern = r"[a-z]{0,8}-[0-9]{0,8}-x{2,4}"

    assert refusal_of(pattern) is None
    assert await blocked(pattern, "a" * 8 + "-" + "1" * 8 + "-xxxx") is True
    assert await blocked("^" + pattern + "$", "q" * length) is False


@pytest.mark.parametrize(
    "pattern", ["^", "$", r"\A", r"\Z", "^()", "^|$", "^.*", ".*$"]
)
def test_a_pattern_that_matches_every_user_agent_is_refused_with_what_was_meant(
    pattern: str,
) -> None:
    refused = refusal_of(pattern)

    assert refused is not None
    assert KIND_UNSUPPORTED_SYNTAX in str(refused)
    assert "a pattern that matches every user agent" in str(refused)
    assert "Nearest accepted form: use ^$ to block only an empty User-Agent" in str(
        refused
    )
    assert "block_empty_user_agent" in str(refused)


@pytest.mark.parametrize("pattern", ["^$", "^bot", "bot$", "x{0,8}bot", r"\A\Z"])
async def test_the_anchored_forms_next_to_the_refused_bare_anchors_keep_their_verdicts(
    pattern: str,
) -> None:
    corpus = ["", "hello", "bot", "bots", "xbot", "x" * 8 + "bot", "Mozilla/5.0", " "]
    for header in corpus:
        assert await blocked(pattern, header) is whole_header(pattern, header), (
            pattern,
            header,
        )
    assert await blocked("^$", "") is True
    assert await blocked("^$", "hello") is False


def test_a_refused_bare_anchor_is_dropped_with_a_warning_when_the_flag_is_off(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        config = SecurityConfig(
            enable_redis=False,
            blocked_user_agents=["$", "curl"],
            fail_on_misconfiguration=False,
        )

    assert config.blocked_user_agents == ["curl"]
    assert any(
        KIND_UNSUPPORTED_SYNTAX in r.getMessage()
        and "matches every user agent" in r.getMessage()
        for r in caplog.records
    )


def test_an_optional_repeat_of_a_character_has_no_literal_and_names_the_spelling() -> (
    None
):
    refused = refusal_of("bot.*z{0,3}")

    assert refused is not None
    assert "a segment without a literal to look for" in str(refused)
    assert "write a repeat of a character as {1,n} instead of {0,n}" in str(refused)


@pytest.mark.parametrize(
    "pattern",
    ["bot.*z{1,3}", "bot.*x{2,4}", "bot.*Z{1,3}", "bot.*zz{0,2}", "bot.*z{2,4}$"],
)
async def test_a_repeat_of_one_character_as_the_last_segment_matches_re_search(
    pattern: str,
) -> None:
    rng = random.Random(1266)
    seen = {True: 0, False: 0}
    for _ in range(600):
        header = "".join(
            rng.choice(["bot", "z", "x", "Z", "zz", "xx", " ", "\n"])
            for _ in range(rng.randint(0, 9))
        )
        verdict = whole_header(pattern, header)
        assert await blocked(pattern, header) is verdict, (pattern, header)
        seen[verdict] += 1
    assert seen[True] > 20
    assert seen[False] > 20
