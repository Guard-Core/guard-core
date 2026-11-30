import base64
import json
import random

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

LITERALS = ("cposix", "csubprocess", "c__builtin__")
SHAPES = ("base64", "base64url", "hex", "jwt")
OPAQUE_ALPHABET_EDGE = "+/=-_."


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


def _chunk(shape: str, rng: random.Random, left: bool) -> str:
    text = _opaque(shape, rng)
    return (
        text.lstrip(OPAQUE_ALPHABET_EDGE) if left else text.rstrip(OPAQUE_ALPHABET_EDGE)
    )


async def _verdicts(value: str) -> tuple[str, str, str]:
    body = json.dumps({"sig": value}).encode()
    requests = (
        MockGuardRequest(
            method="POST",
            headers={
                "content-type": "application/json",
                "content-length": str(len(body)),
            },
            body_content=body,
        ),
        MockGuardRequest(query_params={"sig": value}),
        MockGuardRequest(headers={"x-signature": value}),
    )
    first, second, third = [
        await detect_penetration_attempt(r, SecurityConfig()) for r in requests
    ]
    return (
        ",".join(sorted(first.threat_categories)),
        ",".join(sorted(second.threat_categories)),
        ",".join(sorted(third.threat_categories)),
    )


CLEAN = ("", "", "")
DESERIALIZATION = ("deserialization",) * 3


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("literal", LITERALS)
async def test_a_pickle_literal_inside_an_opaque_value_is_not_a_probe(
    literal: str, shape: str
) -> None:
    rng = random.Random(f"{shape}-{literal}")
    left = _chunk(shape, rng, left=False) + "a"
    right = "b" + _chunk(shape, rng, left=True)
    assert await _verdicts(left + literal + right) == CLEAN
    assert await _verdicts(left + literal.upper() + right) == CLEAN


@pytest.mark.parametrize("left", ["+", "/", "-", "_", "."])
@pytest.mark.parametrize("literal", LITERALS)
async def test_a_pickle_literal_after_an_alphabet_separator_is_not_a_probe(
    literal: str, left: str
) -> None:
    rng = random.Random(f"sep-{literal}")
    head = _chunk("base64url", rng, left=False)
    tail = _chunk("base64url", rng, left=True)
    assert await _verdicts(f"{head}{left}{literal}{tail}") == CLEAN


@pytest.mark.parametrize("literal", LITERALS)
@pytest.mark.parametrize("left", [" ", "\n", '"', "'", "(", "=", ":", ","])
async def test_a_pickle_literal_at_a_token_start_is_a_probe(
    literal: str, left: str
) -> None:
    assert await _verdicts(f"x{left}{literal}Zm9v") == DESERIALIZATION


@pytest.mark.parametrize("literal", LITERALS)
async def test_a_pickle_literal_at_the_edge_of_a_value_is_a_probe(
    literal: str,
) -> None:
    assert await _verdicts(f"{literal}Zm9v") == DESERIALIZATION


@pytest.mark.parametrize(
    "value",
    [
        "Rcposix\nsystem\n(S'id'\ntR.",
        "AAAAcposix\nsystem\n(S'id'\ntR.",
        "Rcsubprocess\ncheck_output\n(S'id'\ntR.",
        "Rc__builtin__\neval\n",
        "0c__builtin__\neval\n",
    ],
)
async def test_a_pickle_global_after_another_opcode_is_still_a_probe(
    value: str,
) -> None:
    for verdict in await _verdicts(value):
        assert "deserialization" in verdict.split(",")


async def test_the_posix_system_pickle_keeps_both_of_its_categories() -> None:
    assert (
        await _verdicts("cposix\nsystem\n(S'id'\ntR.")
        == ("cmd_injection,deserialization",) * 3
    )
