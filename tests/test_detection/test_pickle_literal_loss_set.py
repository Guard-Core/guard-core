import json
import string
import unicodedata

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

LITERAL = "cposix"
ALPHANUMERIC = frozenset(string.ascii_letters + string.digits)
# the critic's neighbour grid: letters, digits, the opaque-alphabet characters,
# whitespace, punctuation, controls, and four characters that normalise or vanish
NEIGHBOURS = [
    *"aZ5+/_.-",
    *(" ", "\n", "\t", ";", ",", "'", '"', "=", "&", "%", "~", "<", ">", "(", ")"),
    *("\\", ":", "|", "!", "@", "#", "$", "*", "?", "[", "]", "{", "}", "^", "`"),
    *("\x00", "\x7f", "é", "ｃ", "٣", "​"),
]
ZERO_WIDTH_SPACE = "​"


def _seen_by_the_engine(value: str) -> str:
    return unicodedata.normalize("NFKC", value).replace(ZERO_WIDTH_SPACE, "")


def _is_flagged_by_the_rule(value: str) -> bool:
    """The loss set, stated: a bare literal is NOT flagged iff its left neighbour, as
    the engine sees it, is a letter, a digit or "+", or one of "/ _ . -" with a letter
    or digit on its right, and no whitespace or newline follows it (the raw view keeps
    a trailing one that the processed views strip)."""
    seen = _seen_by_the_engine(value)
    start = seen.index(LITERAL)
    left = seen[start - 1] if start else None
    after = seen[start + len(LITERAL) :]
    right = after[:1] or None
    if right is not None and right.isspace():
        return True
    if left is None:
        return True
    if left in ALPHANUMERIC or left == "+":
        return False
    if left in "/_.-":
        return right is None or right not in ALPHANUMERIC
    return True


async def _flagged(value: str, carrier: str = "query") -> bool:
    if carrier == "query":
        request = MockGuardRequest(query_params={"sig": value})
    else:
        body = json.dumps({"sig": value}).encode()
        request = MockGuardRequest(
            method="POST",
            headers={
                "content-type": "application/json",
                "content-length": str(len(body)),
            },
            body_content=body,
        )
    result = await detect_penetration_attempt(request, SecurityConfig())
    return "deserialization" in result.threat_categories


@pytest.mark.parametrize("right", [*NEIGHBOURS, ""], ids=repr)
@pytest.mark.parametrize("left", NEIGHBOURS, ids=repr)
async def test_the_loss_set_holds_cell_by_cell_wherever_the_literal_stands(
    left: str, right: str
) -> None:
    after = f"{right}y" if right else ""
    for value in (
        f"x{left}{LITERAL}{after}",
        f"{left}{LITERAL}{after}",
        f"x{left}{LITERAL}{after} tail text",
    ):
        if LITERAL not in _seen_by_the_engine(value):
            continue
        assert await _flagged(value) is _is_flagged_by_the_rule(value), repr(value)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize(
    ("value", "flagged"),
    [
        ("Acposix", False),
        ("Acposix ", True),
        ("Acposix\n", True),
        ("Acposix\t", True),
        ("Acposix\n\n", True),
        ("x/cposixA\n", False),
        ("Acposix y", True),
        ("Acposix\ty", True),
        ("Acposix\ny", True),
        ("q Acposix y", True),
        ("q Acposix\nq", True),
        ("x/cposixA", False),
        ("x/cposixA y", False),
        ("x/cposix y", True),
        ("x/cposix", True),
        ("x/cposix/", True),
        ("x+cposix\nsystem", True),
        ("Acposix\\nsystem", True),
        ("xa+cposixy", False),
    ],
)
async def test_the_whitespace_and_newline_cases_of_the_loss_set(
    value: str, flagged: bool, carrier: str
) -> None:
    assert await _flagged(value, carrier) is flagged


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize(
    "value",
    [
        "x&#65;cposix",
        "&#43;cposix",
        "x&#47;cposixy",
        "x&#47;cposix y",
        "x&#x41;cposix/",
        "x&#45;cposix",
        "x&#46;cposix",
        "x&#95;cposix",
    ],
)
async def test_a_literal_whose_raw_neighbour_is_a_delimiter_is_flagged_in_the_raw_view(
    value: str, carrier: str
) -> None:
    # the decoded view puts a letter or a plus sign beside the literal; the raw view
    # keeps the ";" that ends the character reference, so the rule flags it there
    assert await _flagged(value, carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize(
    "value",
    ["x%41cposix", "x%2Bcposix", "x\\u0041cposix", "xa+cposixy", "x%5fcposixy"],
)
async def test_a_literal_beside_a_letter_digit_or_plus_in_every_view_is_in_the_loss_set(
    value: str, carrier: str
) -> None:
    assert not await _flagged(value, carrier)
