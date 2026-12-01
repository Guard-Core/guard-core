import base64
import json
import random
import urllib.parse

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

WORDS = (
    "CSCOE",
    "dana-na",
    "dana-cached",
    "sslvpn",
    "RDWeb",
    "sonicui",
    "myvpn",
    "vpntunnel",
    "global-protect",
)
BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
DASHED_SHAPES = (("x-", ""), ("", "-portal"), ("", "_login"), ("my-", "-gw"))
PAD_SIZES = (8, 16, 20, 32, 43, 64, 86)
DOTTED_HOSTS = (
    "sslvpn.corp.example.com",
    "myvpn.example-corp.net",
    "x.RDWeb." + "y" * 18,
    "dana-na.cgi." + "z" * 13,
    "A" * 20 + ".myvpn",
    "sslvpn-gw.corp.example.com",
    "myvpn-portal.example.com",
    "vpn.global-protect-gw.example.org",
    "aaaa.sslvpn-portal.bbbb.cccc",
)


def _pad(rng: random.Random, size: int) -> str:
    return "".join(rng.choice(BASE64URL) for _ in range(size))


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _b64url_json(claims: dict[str, str]) -> str:
    return _b64url(json.dumps(claims, separators=(",", ":")).encode())


def _json_request(
    body: bytes, content_type: str = "application/json"
) -> MockGuardRequest:
    return MockGuardRequest(
        method="POST",
        headers={"content-type": content_type, "content-length": str(len(body))},
        body_content=body,
    )


async def _categories(request: MockGuardRequest) -> list[str]:
    return sorted(
        (await detect_penetration_attempt(request, SecurityConfig())).threat_categories
    )


async def _verdicts(value: str) -> tuple[bool, bool]:
    body = _json_request(json.dumps({"sig": value}).encode())
    query = MockGuardRequest(query_params={"sig": value})
    return (
        bool(await _categories(body)),
        bool(await _categories(query)),
    )


FLAGGED = (True, True)
CLEAN = (False, False)


@pytest.mark.parametrize(
    ("attack", "category"),
    [
        (b"cposix\nsystem\n(S'id'\ntR.", "deserialization"),
        (b"cposix\nsystem\n(S'id'\ntR.", "cmd_injection"),
        (b"<script>alert(1)</script>", "xss"),
        (b"https://198.51.100.7/myvpn/", "recon"),
    ],
)
async def test_an_encoded_attack_is_flagged_as_a_value_of_every_carrier(
    attack: bytes, category: str
) -> None:
    value = _b64url(attack)
    assert category in await _categories(MockGuardRequest(query_params={"sig": value}))
    assert category in await _categories(
        _json_request(json.dumps({"sig": value}).encode())
    )
    if category != "recon":
        assert category in await _categories(
            MockGuardRequest(headers={"x-signature": value})
        )


@pytest.mark.parametrize("word", WORDS)
async def test_a_whole_word_value_is_flagged(word: str) -> None:
    assert await _verdicts(word) == FLAGGED


@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize(("before", "after"), DASHED_SHAPES)
async def test_a_dashed_whole_value_shorter_than_a_token_is_flagged(
    word: str, before: str, after: str
) -> None:
    value = f"{before}{word}{after}"
    assert len(value) < 22
    assert await _verdicts(value) == FLAGGED


@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize("size", PAD_SIZES)
async def test_a_word_inside_a_base64url_run_is_one_word_of_an_opaque_token(
    word: str, size: int
) -> None:
    rng = random.Random(f"{word}-{size}")
    for value in (
        f"{word}-{_pad(rng, size)}",
        f"{_pad(rng, size)}_{word}",
        f"{_pad(rng, size // 2)}-{word}_{_pad(rng, size - size // 2)}",
    ):
        expected = FLAGGED if len(value) < 22 else CLEAN
        assert await _verdicts(value) == expected, value


@pytest.mark.parametrize("word", WORDS)
async def test_a_dot_or_a_tilde_beside_a_word_is_a_probe_inside_a_token(
    word: str,
) -> None:
    for value in (
        "Aa" * 12 + "." + word,
        "Aa" * 12 + "~" + word + "~",
        "Aa" * 12 + "." + word + ".",
    ):
        assert await _verdicts(value) == FLAGGED, value


@pytest.mark.parametrize("word", WORDS)
@pytest.mark.parametrize("outside", ["/", "+", "=", "%", " ", '"', "'"])
async def test_a_value_holding_a_character_outside_the_token_grammar_is_flagged(
    word: str, outside: str
) -> None:
    rng = random.Random(f"outside-{word}")
    token = f"{_pad(rng, 16)}-{word}_{_pad(rng, 12)}"
    assert await _verdicts(token) == CLEAN
    for value in (token + outside, outside + token, token + outside + _pad(rng, 4)):
        assert await _verdicts(value) == FLAGGED, value


@pytest.mark.parametrize("word", WORDS)
async def test_a_token_that_holds_a_word_without_its_border_letters_is_clean(
    word: str,
) -> None:
    rng = random.Random(f"letters-{word}")
    token = f"{_pad(rng, 16)}x{word}y{_pad(rng, 12)}"
    assert await _verdicts(token) == CLEAN


def _signed_token_shapes(word: str) -> dict[str, str]:
    rng = random.Random(f"jwt-{word}")
    flanked = f"{_pad(rng, 20)}-{word}_{_pad(rng, 16)}"
    return {
        "jws hs256": f"{_b64url_json({'alg': 'HS256', 'typ': 'JWT'})}"
        f".{_b64url_json({'sub': '1'})}.{flanked}",
        "jwt rs256 alg only": f"{_b64url_json({'alg': 'RS256'})}"
        f".{_b64url_json({'sub': '1'})}.{flanked}",
        "word in the payload segment": f"{_b64url_json({'alg': 'HS256'})}"
        f".{_pad(rng, 10)}_{word}-{_pad(rng, 18)}.{_pad(rng, 43)}",
        "sd-jwt disclosures": f"{_b64url_json({'alg': 'RS256'})}"
        f".{_b64url_json({'sub': '1'})}.{_pad(rng, 43)}"
        f"~{_pad(rng, 10)}-{word}_{_pad(rng, 12)}~{_pad(rng, 22)}",
        "jwe five segments": ".".join(
            (_b64url_json({"alg": "dir"}), "", _pad(rng, 16), flanked, _pad(rng, 22))
        ),
    }


@pytest.mark.parametrize("shape", list(_signed_token_shapes("myvpn")))
@pytest.mark.parametrize("word", WORDS)
async def test_a_word_inside_a_signed_token_is_not_a_probe(
    word: str, shape: str
) -> None:
    assert await _verdicts(_signed_token_shapes(word)[shape]) == CLEAN


@pytest.mark.parametrize("host", DOTTED_HOSTS)
async def test_a_dotted_host_or_probe_stays_flagged(host: str) -> None:
    assert await _verdicts(host) == FLAGGED


@pytest.mark.parametrize("value", ["dana-na.cgi", "x.RDWeb.y"])
async def test_a_dotless_slashless_probe_stays_flagged(value: str) -> None:
    assert await _verdicts(value) == FLAGGED


async def test_a_word_in_the_decoded_claims_of_a_token_is_still_a_probe() -> None:
    header = _b64url_json({"alg": "RS256"})
    signature = "S" * 43
    claim = f"{header}.{_b64url_json({'sub': 'myvpn-user'})}.{signature}"
    assert await _verdicts(claim) == FLAGGED
    only_signature = (
        f"{header}.{_b64url_json({'sub': '1'})}.{'Qk1a' * 4}-myvpn_{'Qk1a' * 5}"
    )
    assert await _verdicts(only_signature) == CLEAN
    neither = f"{header}.{_b64url_json({'sub': '1'})}.{signature}"
    assert await _verdicts(neither) == CLEAN


def test_an_opaque_token_is_a_value_with_a_long_segment_of_the_token_grammar() -> None:
    from guard_core.handlers._suspatterns_opaque_token import is_opaque_token

    long_run = "Ab" * 11
    short_run = "Ab" * 10 + "A"
    assert is_opaque_token(long_run)
    assert is_opaque_token("A" * 3 + "." + long_run + "~" + "C")
    assert not is_opaque_token(short_run)
    assert not is_opaque_token(short_run + "." + short_run)
    assert not is_opaque_token(long_run + "=")
    assert not is_opaque_token(long_run + "/")
    assert not is_opaque_token("." + long_run)
    assert not is_opaque_token(long_run + " ")


TOKEN = f"{'Qk1a' * 4}-myvpn_{'Qk1a' * 3}"
JSON_TEXT = json.dumps({"sig": TOKEN})


@pytest.mark.parametrize(
    "request_of",
    [
        pytest.param(
            lambda: MockGuardRequest(query_params={"sig": TOKEN}), id="query value"
        ),
        pytest.param(lambda: _json_request(JSON_TEXT.encode()), id="json body leaf"),
        pytest.param(
            lambda: _json_request(json.dumps([TOKEN]).encode()),
            id="json body list item",
        ),
        pytest.param(
            lambda: _json_request(
                f"sig={TOKEN}".encode(), "application/x-www-form-urlencoded"
            ),
            id="form field",
        ),
        pytest.param(
            lambda: _json_request(
                f"sig={urllib.parse.quote(TOKEN)}".encode(),
                "application/x-www-form-urlencoded",
            ),
            id="percent-encoded form field",
        ),
        pytest.param(
            lambda: _json_request(
                (
                    '--B\r\nContent-Disposition: form-data; name="sig"\r\n\r\n'
                    f"{TOKEN}\r\n--B--\r\n"
                ).encode(),
                "multipart/form-data; boundary=B",
            ),
            id="multipart field",
        ),
        pytest.param(
            lambda: MockGuardRequest(headers={"x-signature": TOKEN}),
            id="header value",
        ),
        pytest.param(
            lambda: MockGuardRequest(headers={"cookie": f"sid={TOKEN}"}),
            id="cookie",
        ),
    ],
)
async def test_the_token_is_clean_in_every_view_that_scans_it_as_a_whole_value(
    request_of: object,
) -> None:
    assert callable(request_of)
    assert await _categories(request_of()) == []


@pytest.mark.parametrize(
    "request_of",
    [
        pytest.param(
            lambda: MockGuardRequest(query_params={"p": JSON_TEXT}),
            id="query value holding a json text",
        ),
        pytest.param(
            lambda: _json_request(json.dumps({"p": JSON_TEXT}).encode()),
            id="json string holding a json text",
        ),
        pytest.param(
            lambda: _json_request(JSON_TEXT.encode(), "text/plain"),
            id="json text of a text body",
        ),
        pytest.param(
            lambda: _json_request(JSON_TEXT.encode(), "application/octet-stream"),
            id="json text of a binary body",
        ),
        pytest.param(
            lambda: MockGuardRequest(path=f"/api/{TOKEN}"), id="url path segment"
        ),
    ],
)
async def test_the_token_inside_a_larger_text_keeps_the_neighbour_rule(
    request_of: object,
) -> None:
    assert callable(request_of)
    assert await _categories(request_of()) == ["recon"]


LONG_LABEL_HOSTS = (
    "sslvpn-gateway-production-eu.example.com",
    "myvpn-portal-gateway-eu-west-1.example.com",
    "SSLVPN-Gateway-Production-EU.example.com",
    "sslvpn-gateway-production-eu.example.xn--p1ai",
    "sslvpn-gateway-production-eu.example.com.",
    "internal_sslvpn-gateway-prod.corp.example.com",
    "sslvpn-gateway-production-eu",
    "myvpn-portal-gateway-eu-west-1",
    "my-sslvpn-setup-guide-for-everyone",
    "sslvpn-gw.corp.example.com",
)


@pytest.mark.parametrize("value", LONG_LABEL_HOSTS)
async def test_a_host_name_or_slug_with_a_long_label_keeps_the_neighbour_rule(
    value: str,
) -> None:
    assert await _verdicts(value) == FLAGGED


def test_a_host_name_and_a_single_case_value_are_not_opaque_tokens() -> None:
    from guard_core.handlers._suspatterns_opaque_token import is_opaque_token

    for host in LONG_LABEL_HOSTS:
        assert not is_opaque_token(host), host
    assert not is_opaque_token("a" * 30)
    assert not is_opaque_token("A" * 30 + "." + "b" * 30 + "~" + "C" * 30)
    assert is_opaque_token("Aa" * 12)
    assert is_opaque_token("a" * 11 + "A" + "b" * 11)
    # the longest segment, not any segment, holds both cases
    assert not is_opaque_token("aB" + "." + "c" * 30)
    # a segment of 64 characters is not a DNS label, so this is no host name
    assert is_opaque_token("Aa" * 32 + ".example.com")
    # one more dotted shape with a digit in the last segment is not a host name
    assert is_opaque_token("Aa" * 12 + ".com1")
