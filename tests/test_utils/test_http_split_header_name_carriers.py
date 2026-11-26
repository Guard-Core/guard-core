import json
from urllib.parse import quote

import pytest

from guard_core.detection_result import DetectionResult
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest
from tests.http_split_benign_samples import (
    FREE_TEXT_VALUES,
    MULTI_LINE_BENIGN_SAMPLES,
    REAL_SYNTAX_VALUES,
    TEN_MORE_BENIGN_SAMPLES,
    V440_FLAGGED_VALUES,
)

_BOUNDARY = "B0"


def _multipart(value: str) -> bytes:
    return (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="f"\r\n\r\n'
        f"{value}\r\n--{_BOUNDARY}--\r\n"
    ).encode()


def _carriers(value: str) -> dict[str, tuple[str, bytes]]:
    return {
        "json": ("application/json", json.dumps({"f": value}).encode()),
        "form": (
            "application/x-www-form-urlencoded",
            f"q={quote(value, safe='%')}".encode(),
        ),
        "multipart": (f"multipart/form-data; boundary={_BOUNDARY}", _multipart(value)),
        "text": ("text/plain", value.encode()),
    }


async def _scan_body(kind: str, value: str) -> DetectionResult:
    content_type, body = _carriers(value)[kind]
    request = MockGuardRequest(
        method="POST",
        headers={"content-type": content_type, "content-length": str(len(body))},
        body_content=body,
    )
    return await detect_penetration_attempt(request, SecurityConfig())


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
@pytest.mark.parametrize("name", ["X-Injected", "Note"])
@pytest.mark.parametrize("value", ["x\r\n{}: y", "x%0d%0a{}:%20y"])
async def test_an_unlisted_header_name_is_clean_in_every_body_carrier(
    kind: str, name: str, value: str
) -> None:
    result = await _scan_body(kind, value.format(name))
    assert "http_split" not in result.threat_categories


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
@pytest.mark.parametrize("name", list(REAL_SYNTAX_VALUES))
@pytest.mark.parametrize("encoded", [False, True], ids=["literal", "encoded"])
async def test_a_listed_header_name_with_its_real_syntax_is_flagged_in_every_carrier(
    kind: str, name: str, encoded: bool
) -> None:
    value = REAL_SYNTAX_VALUES[name]
    text = (
        f"x%0d%0a{name}:%20{quote(value, safe='')}"
        if encoded
        else f"x\r\n{name}: {value}"
    )
    result = await _scan_body(kind, text)
    assert "http_split" in result.threat_categories


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
@pytest.mark.parametrize("name", list(FREE_TEXT_VALUES))
async def test_a_listed_header_name_with_free_text_is_clean_in_every_carrier(
    kind: str, name: str
) -> None:
    result = await _scan_body(kind, f"x\n{name}: {FREE_TEXT_VALUES[name]}")
    assert "http_split" not in result.threat_categories


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
@pytest.mark.parametrize("name", list(V440_FLAGGED_VALUES))
async def test_location_and_set_cookie_keep_the_v440_form_in_every_carrier(
    kind: str, name: str
) -> None:
    result = await _scan_body(kind, f"x\n{name}: {V440_FLAGGED_VALUES[name]}")
    assert "http_split" in result.threat_categories


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
async def test_multi_line_samples_give_no_http_split_in_any_body_carrier(
    kind: str,
) -> None:
    flagged = [
        sample[:40]
        for sample in MULTI_LINE_BENIGN_SAMPLES
        if "http_split" in (await _scan_body(kind, sample)).threat_categories
    ]
    assert flagged == []


async def test_multi_line_query_values_give_no_http_split() -> None:
    flagged = []
    for sample in MULTI_LINE_BENIGN_SAMPLES:
        request = MockGuardRequest(query_params={"q": sample})
        result = await detect_penetration_attempt(request, SecurityConfig())
        if "http_split" in result.threat_categories:
            flagged.append(sample[:40])
    assert flagged == []


@pytest.mark.parametrize("name", ["X-Injected", "Note"])
async def test_an_unlisted_name_in_a_query_value_is_clean_and_in_a_header_is_flagged(
    name: str,
) -> None:
    value = f"x\r\n{name}: y"
    query = MockGuardRequest(query_params={"q": value})
    header = MockGuardRequest(headers={"X-Test": value})
    assert (
        "http_split"
        not in (
            await detect_penetration_attempt(query, SecurityConfig())
        ).threat_categories
    )
    assert (
        "http_split"
        in (
            await detect_penetration_attempt(header, SecurityConfig())
        ).threat_categories
    )


async def test_a_referer_url_with_an_encoded_multi_line_query_is_clean() -> None:
    clean = MockGuardRequest(
        headers={"Referer": "https://site/search?q=line%0D%0ANote:%20x"}
    )
    attack = MockGuardRequest(
        headers={"Referer": "https://site/search?q=line%0D%0ASet-Cookie:%20a=b"}
    )
    assert (
        "http_split"
        not in (
            await detect_penetration_attempt(clean, SecurityConfig())
        ).threat_categories
    )
    assert (
        "http_split"
        in (
            await detect_penetration_attempt(attack, SecurityConfig())
        ).threat_categories
    )


def _junk_headers(extra: dict[str, str]) -> dict[str, str]:
    return {**{f"x-junk-{i}": "v" for i in range(300)}, **extra}


@pytest.mark.parametrize(
    "value",
    ["a%0d%0aNote: b", "a%0d%0aSet-Cookie: b", "a\r\nX-Injected: b"],
    ids=["encoded_any_name", "encoded_listed", "raw_any_name"],
)
async def test_a_line_break_in_a_header_past_the_scan_budget_is_flagged(
    value: str,
) -> None:
    request = MockGuardRequest(headers=_junk_headers({"x-test": value}))
    result = await detect_penetration_attempt(request, SecurityConfig())
    assert "http_split" in result.threat_categories
    assert result.trigger_info.startswith("Remaining headers")


async def test_ordinary_headers_past_the_scan_budget_are_not_http_split() -> None:
    headers = _junk_headers(
        {"content-type": "text/plain", "cache-control": "no-cache", "link": "<x>"}
    )
    request = MockGuardRequest(headers=headers)
    result = await detect_penetration_attempt(request, SecurityConfig())
    assert "http_split" not in result.threat_categories


@pytest.mark.parametrize("kind", ["json", "form", "multipart", "text"])
async def test_ten_more_multi_line_samples_give_no_http_split_in_any_carrier(
    kind: str,
) -> None:
    flagged = [
        sample[:40]
        for sample in TEN_MORE_BENIGN_SAMPLES
        if "http_split" in (await _scan_body(kind, sample)).threat_categories
    ]
    assert flagged == []
