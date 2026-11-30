import base64
import json
import random
import urllib.parse

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

PURE_WORDS = (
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
WORDS_WITHOUT_A_PLUS_FORM = tuple(word for word in PURE_WORDS if word != "CSCOE")
PANEL_PATHS = (
    "/+CSCOE+/logon.html",
    "/dana-na/auth/url_default/welcome.cgi",
    "/dana-cached/hc/HostCheckerInstaller.osx",
    "/sslvpn/Login/Login",
    "/RDWeb/Pages/en-US/login.aspx",
    "/owa/auth/logon.aspx",
    "/ecp/",
    "/global-protect/login.esp",
    "/ssl-vpn/hipreport.esp",
    "/svpn/index.cgi",
    "/sonicui/7/login/",
    "/remote/login?lang=en",
    "/myvpn/",
    "/vpntunnel/",
    "/versa/login",
    "/rdweb/",
    "/RDWEB/",
)
STRUCTURED_PATHS = {"/owa/auth/logon.aspx", "/ecp/", "/remote/login?lang=en"}
FLANKED_PROBE_SHAPES = {
    "slashes then a panel path": "/" * 64 + "RDWeb/Pages/en-US/login.aspx",
    "long proxy prefix": "/" + "a" * 64 + "/RDWeb/Pages/en-US/login",
    "long dotless query path": "/x/y/" + "z/" * 32 + "myvpn/connect",
    "panel path then padding": "/myvpn/" + "A" * 64,
    "panel directory then padding": "/RDWeb/Pages/" + "A" * 64,
    "prefix and suffix padded": "/" + "b" * 64 + "/RDWeb/Pages/" + "A" * 64,
}
SHAPES = ("base64", "base64url", "hex", "jwt")


def _random_bytes(rng: random.Random, size: int) -> bytes:
    return bytes(rng.getrandbits(8) for _ in range(size))


def _opaque(shape: str, rng: random.Random, size: int = 600) -> str:
    if shape == "base64":
        return base64.b64encode(_random_bytes(rng, size)).decode()
    if shape == "base64url":
        return base64.urlsafe_b64encode(_random_bytes(rng, size)).decode().rstrip("=")
    if shape == "hex":
        return _random_bytes(rng, size).hex()
    return ".".join(
        base64.urlsafe_b64encode(_random_bytes(rng, part)).decode().rstrip("=")
        for part in (36, size, 64)
    )


def _alnum_edge(text: str, left: bool) -> str:
    kept = text.lstrip("+/=-_.") if left else text.rstrip("+/=-_.")
    return kept


async def _flagged_in_body(value: str) -> bool:
    body = json.dumps({"sig": value}).encode()
    request = MockGuardRequest(
        method="POST",
        headers={"content-type": "application/json", "content-length": str(len(body))},
        body_content=body,
    )
    return (await detect_penetration_attempt(request, SecurityConfig())).is_threat


async def _flagged_in_query(value: str) -> bool:
    request = MockGuardRequest(query_params={"sig": value})
    return (await detect_penetration_attempt(request, SecurityConfig())).is_threat


async def _flagged_in_both(value: str) -> tuple[bool, bool]:
    return await _flagged_in_body(value), await _flagged_in_query(value)


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("word", PURE_WORDS)
async def test_a_panel_word_inside_an_opaque_value_is_not_a_probe(
    word: str, shape: str
) -> None:
    rng = random.Random(f"{shape}-{word}")
    left = _alnum_edge(_opaque(shape, rng), left=False) + "a"
    right = "b" + _alnum_edge(_opaque(shape, rng), left=True)
    assert await _flagged_in_both(left + word + right) == (False, False)
    assert await _flagged_in_both(left + word.upper() + right) == (False, False)


@pytest.mark.parametrize("word", WORDS_WITHOUT_A_PLUS_FORM)
@pytest.mark.parametrize("right", ["/", "=", "+", "/x/"])
async def test_a_panel_word_after_a_plus_in_base64_is_not_a_probe(
    word: str, right: str
) -> None:
    rng = random.Random(f"plus-{word}")
    left = _alnum_edge(_opaque("base64", rng, 1800), left=False)
    tail = _alnum_edge(_opaque("base64", rng, 1800), left=True)
    assert await _flagged_in_both(f"{left}+{word}{right}{tail}") == (False, False)


@pytest.mark.parametrize("left", ["-", "_", "."])
@pytest.mark.parametrize("word", WORDS_WITHOUT_A_PLUS_FORM + ("CSCOE",))
async def test_a_panel_word_after_a_url_safe_or_dotted_separator_is_not_a_probe(
    word: str, left: str
) -> None:
    rng = random.Random(f"sep-{word}")
    head = _alnum_edge(_opaque("base64url", rng), left=False)
    tail = _alnum_edge(_opaque("base64url", rng), left=True)
    assert await _flagged_in_both(f"{head}{left}{word}{left}{tail}") == (False, False)


@pytest.mark.parametrize("word", PURE_WORDS)
@pytest.mark.parametrize("left", ["/", "=", '"', "'", " ", "?", "&", ";", ",", "("])
async def test_a_panel_word_after_a_boundary_character_is_a_probe(
    word: str, left: str
) -> None:
    assert await _flagged_in_both(f"x{left}{word}/y") == (True, True)


@pytest.mark.parametrize("word", PURE_WORDS)
async def test_a_panel_word_at_the_edge_of_a_value_is_a_probe(word: str) -> None:
    assert await _flagged_in_both(f"{word}/y") == (True, True)
    assert await _flagged_in_both(f"/{word}") == (True, True)
    assert await _flagged_in_both(f"x/{word}") == (True, True)


@pytest.mark.parametrize("word", PURE_WORDS)
@pytest.mark.parametrize("right", ["a", "Z", "0"])
async def test_a_panel_word_followed_by_a_letter_or_digit_is_not_a_probe(
    word: str, right: str
) -> None:
    assert await _flagged_in_both(f"x/{word}{right}") == (False, False)


@pytest.mark.parametrize("right", ["/", "=", "?", ".", "-", "_", "+", " ", ""])
async def test_a_panel_word_followed_by_a_delimiter_is_a_probe(right: str) -> None:
    assert await _flagged_in_both(f"x/myvpn{right}") == (True, True)


async def test_the_cscoe_panel_keeps_its_plus_signs() -> None:
    assert await _flagged_in_both("/+CSCOE+/logon.html") == (True, True)
    assert await _flagged_in_both("+CSCOE+/logon.html") == (True, True)
    assert await _flagged_in_both("x/+CSCOE+/logon.html") == (True, True)


def _carriers(path: str) -> dict[str, MockGuardRequest]:
    relative = path.lstrip("/")

    def form(text: str) -> MockGuardRequest:
        body = text.encode()
        return MockGuardRequest(
            method="POST",
            headers={
                "content-type": "application/x-www-form-urlencoded",
                "content-length": str(len(body)),
            },
            body_content=body,
        )

    json_body = json.dumps({"url": "https://198.51.100.7" + path}).encode()
    return {
        "json": MockGuardRequest(
            method="POST",
            headers={
                "content-type": "application/json",
                "content-length": str(len(json_body)),
            },
            body_content=json_body,
        ),
        "form": form("next=" + path),
        "form-encoded": form("next=" + urllib.parse.quote(path, safe="")),
        "query": MockGuardRequest(query_params={"target": path}),
        "relative": form("page=" + relative),
        "referer": MockGuardRequest(headers={"referer": "https://203.0.113.9" + path}),
    }


def _v440_flagged(path: str, carrier: str) -> bool:
    if carrier == "referer":
        return False
    return not (carrier == "relative" and path in STRUCTURED_PATHS)


@pytest.mark.parametrize("carrier", list(_carriers("/")))
@pytest.mark.parametrize("path", PANEL_PATHS)
async def test_every_published_panel_path_keeps_its_verdict_in_every_carrier(
    path: str, carrier: str
) -> None:
    result = await detect_penetration_attempt(
        _carriers(path)[carrier], SecurityConfig()
    )
    assert result.is_threat is _v440_flagged(path, carrier)


@pytest.mark.parametrize("carrier", list(_carriers("/")))
@pytest.mark.parametrize("shape", sorted(FLANKED_PROBE_SHAPES))
async def test_a_panel_path_inside_long_padding_keeps_its_verdict(
    shape: str, carrier: str
) -> None:
    path = FLANKED_PROBE_SHAPES[shape]
    result = await detect_penetration_attempt(
        _carriers(path)[carrier], SecurityConfig()
    )
    assert result.is_threat is _v440_flagged(path, carrier)
