import base64
import json
import random

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

PICKLE_LITERALS = ("cposix", "csubprocess", "c__builtin__")
BASE64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
DASHED_SHAPES = (("x-", ""), ("", "-portal"), ("", "_login"), ("my-", "-gw"))
PAD_SIZES = (8, 16, 20, 32, 43, 64, 86)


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


@pytest.mark.parametrize("word", PICKLE_LITERALS)
async def test_a_whole_pickle_literal_value_is_flagged(word: str) -> None:
    assert await _verdicts(word) == FLAGGED


@pytest.mark.parametrize("word", PICKLE_LITERALS)
@pytest.mark.parametrize(("before", "after"), DASHED_SHAPES)
async def test_a_dashed_pickle_literal_shorter_than_a_token_is_flagged(
    word: str, before: str, after: str
) -> None:
    value = f"{before}{word}{after}"
    assert len(value) < 22
    assert await _verdicts(value) == FLAGGED


@pytest.mark.parametrize("word", PICKLE_LITERALS)
@pytest.mark.parametrize("size", PAD_SIZES)
async def test_a_pickle_literal_inside_a_base64url_run_is_one_word_of_an_opaque_token(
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


@pytest.mark.parametrize("word", PICKLE_LITERALS)
async def test_a_dot_or_a_tilde_beside_a_pickle_literal_is_a_probe_inside_a_token(
    word: str,
) -> None:
    for value in (
        "Aa" * 12 + "." + word,
        "Aa" * 12 + "~" + word + "~",
        "Aa" * 12 + "." + word + ".",
    ):
        assert await _verdicts(value) == FLAGGED, value


@pytest.mark.parametrize("word", PICKLE_LITERALS)
@pytest.mark.parametrize("outside", ["/", "+", "=", "%", " ", '"', "'"])
async def test_a_pickle_literal_in_a_value_outside_the_token_grammar_is_flagged(
    word: str, outside: str
) -> None:
    rng = random.Random(f"outside-{word}")
    token = f"{_pad(rng, 16)}-{word}_{_pad(rng, 12)}"
    assert await _verdicts(token) == CLEAN
    for value in (token + outside, outside + token, token + outside + _pad(rng, 4)):
        assert await _verdicts(value) == FLAGGED, value


@pytest.mark.parametrize("word", PICKLE_LITERALS)
async def test_a_token_that_holds_a_pickle_literal_without_its_border_letters_is_clean(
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
@pytest.mark.parametrize("word", PICKLE_LITERALS)
async def test_a_pickle_literal_inside_a_signed_token_is_not_a_probe(
    word: str, shape: str
) -> None:
    assert await _verdicts(_signed_token_shapes(word)[shape]) == CLEAN


@pytest.mark.parametrize("literal", PICKLE_LITERALS)
async def test_a_dot_or_tilde_before_a_pickle_literal_follows_the_union_loss_set(
    literal: str,
) -> None:
    # the loss set: a left letter, digit or "+", or a left "/ _ . -" with a right
    # letter or digit; a "~" is none of those, a "." loses only before a letter
    padding = "Aa" * 12
    assert await _verdicts(f"{padding}~{literal}Y") == FLAGGED
    assert await _verdicts(f"{padding}~{literal}") == FLAGGED
    assert await _verdicts(f"{padding}.{literal}") == FLAGGED
    assert await _verdicts(f"{padding}.{literal}.{padding}") == FLAGGED
    assert await _verdicts(f"{padding}.{literal}Y") == CLEAN
    assert await _verdicts(f"{padding}.{literal}Y{padding}") == CLEAN
