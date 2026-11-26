import glob
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from tests.http_split_benign_samples import (
    FREE_TEXT_VALUES,
    MULTI_LINE_BENIGN_SAMPLES,
    REAL_SYNTAX_VALUES,
    V440_FLAGGED_VALUES,
)

_ANY_NAME_CONTEXTS = ["header", "url_path"]
_LIST_ONLY_CONTEXTS = ["query_param", "request_body", "unknown"]
_CASES_DIR = (
    next(p for p in Path(__file__).resolve().parents if (p / "specs").is_dir())
    / "specs"
    / "fixtures"
    / "cases"
)


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


async def _flagged(value: str, context: str) -> bool:
    result = await sus_patterns_handler.detect(
        content=value, ip_address="203.0.113.9", context=context
    )
    return any(threat.get("category") == "http_split" for threat in result["threats"])


def _literal_and_encoded(name: str, value: str = "y") -> list[str]:
    return [f"x\r\n{name}: {value}", f"x%0d%0a{name}:%20{quote(value, safe='')}"]


def _free_text_forms(name: str, value: str) -> list[str]:
    return [f"x\n{name}: {value}", f"x%0a{name}:%20{quote(value, safe='')}"]


@pytest.mark.parametrize("context", _ANY_NAME_CONTEXTS)
@pytest.mark.parametrize("name", ["X-Injected", "Note", "Vary", "X-Forwarded-Host"])
async def test_any_header_name_after_a_crlf_is_flagged_in_header_and_path(
    name: str, context: str
) -> None:
    for value in _literal_and_encoded(name):
        assert await _flagged(value, context) is True


@pytest.mark.parametrize("context", _LIST_ONLY_CONTEXTS)
@pytest.mark.parametrize("name", ["X-Injected", "Note", "Subject", "Phone", "Re"])
async def test_an_unlisted_name_after_a_crlf_stays_clean_in_query_body_and_unknown(
    name: str, context: str
) -> None:
    for value in _literal_and_encoded(name):
        assert await _flagged(value, context) is False


@pytest.mark.parametrize(
    "context", [*_ANY_NAME_CONTEXTS, *_LIST_ONLY_CONTEXTS, "header:x-test"]
)
@pytest.mark.parametrize("name", list(REAL_SYNTAX_VALUES))
async def test_every_listed_name_with_its_real_syntax_is_flagged_in_every_context(
    name: str, context: str
) -> None:
    for value in _literal_and_encoded(name, REAL_SYNTAX_VALUES[name]):
        assert await _flagged(value, context) is True


@pytest.mark.parametrize("context", _LIST_ONLY_CONTEXTS)
@pytest.mark.parametrize("name", list(FREE_TEXT_VALUES))
async def test_a_listed_name_with_free_text_stays_clean_in_query_body_and_unknown(
    name: str, context: str
) -> None:
    for value in _free_text_forms(name, FREE_TEXT_VALUES[name]):
        assert await _flagged(value, context) is False


@pytest.mark.parametrize("context", _ANY_NAME_CONTEXTS)
@pytest.mark.parametrize("name", list(FREE_TEXT_VALUES))
async def test_a_listed_name_with_free_text_is_flagged_in_header_and_path(
    name: str, context: str
) -> None:
    for value in _free_text_forms(name, FREE_TEXT_VALUES[name]):
        assert await _flagged(value, context) is True


@pytest.mark.parametrize("context", [*_ANY_NAME_CONTEXTS, *_LIST_ONLY_CONTEXTS])
@pytest.mark.parametrize("name", list(V440_FLAGGED_VALUES))
async def test_location_and_set_cookie_keep_the_v440_form_with_any_value(
    name: str, context: str
) -> None:
    for value in _free_text_forms(name, V440_FLAGGED_VALUES[name]):
        assert await _flagged(value, context) is True


@pytest.mark.parametrize("context", [*_ANY_NAME_CONTEXTS, *_LIST_ONLY_CONTEXTS])
async def test_a_status_line_after_a_crlf_is_flagged_in_every_context(
    context: str,
) -> None:
    assert await _flagged("x\r\nHTTP/1.1 200 OK", context) is True
    assert await _flagged("x%0d%0aHTTP/1.1%20200%20OK", context) is True


async def test_the_unknown_context_takes_the_list_rule_like_a_body() -> None:
    assert await _flagged("a\r\nNote: call me", "unknown") is False
    assert await _flagged("a\r\nSet-Cookie: a=b", "unknown") is True


@pytest.mark.parametrize(
    "header", ["header:referer", "header:Referer", "header:origin"]
)
async def test_url_carrying_headers_take_the_list_rule_on_their_decoded_view(
    header: str,
) -> None:
    clean = "https://site/search?q=line%0D%0ANote:%20x"
    attack = "https://site/search?q=line%0D%0ASet-Cookie:%20a=b"
    assert await _flagged(clean, header) is False
    assert await _flagged(attack, header) is True


@pytest.mark.parametrize("header", ["header:referer", "header:origin"])
async def test_a_raw_crlf_in_a_url_carrying_header_still_takes_any_name(
    header: str,
) -> None:
    assert await _flagged("https://site/\r\nNote: x", header) is True


async def test_other_headers_take_any_name_on_the_decoded_view() -> None:
    assert await _flagged("a%0d%0aNote:%20x", "header:x-test") is True


def _conformance_benign_contents() -> list[str]:
    contents: list[str] = []
    for name in sorted(glob.glob(str(_CASES_DIR / "*.json"))):
        for case in json.loads(Path(name).read_text()).get("cases", []):
            given, expected = case.get("input", {}), case.get("expected", {})
            if (
                isinstance(given, dict)
                and isinstance(given.get("content"), str)
                and expected.get("is_threat") is False
            ):
                contents.append(given["content"])
    return contents


def _benchmark_benign_payloads() -> list[str]:
    from tests.test_sus_patterns.test_detection_benchmark import BENIGN_CORPUS

    return [case.payload for case in BENIGN_CORPUS]


async def test_the_benign_corpus_and_multi_line_samples_give_no_http_split() -> None:
    corpus = _benchmark_benign_payloads() + _conformance_benign_contents()
    assert len(corpus) >= 400
    assert len(MULTI_LINE_BENIGN_SAMPLES) >= 40
    hits: list[tuple[str, str]] = []
    for value in [*corpus, *MULTI_LINE_BENIGN_SAMPLES]:
        for context in _LIST_ONLY_CONTEXTS:
            if await _flagged(value, context):
                hits.append((context, value[:40]))
        referer = "https://site/search?q=" + quote(value)
        if await _flagged(referer, "header:referer"):
            hits.append(("header:referer", value[:40]))
    assert hits == []
