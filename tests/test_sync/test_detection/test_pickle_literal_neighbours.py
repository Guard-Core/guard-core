import json
import string

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest

LITERALS = ("cposix", "csubprocess", "c__builtin__")
PRINTABLE = [c for c in string.printable if c not in "\r\n\x0b\x0c"]
LETTERS_AND_DIGITS = frozenset(string.ascii_letters + string.digits)
NEWLINE_TAIL = "\nsystem\n(S'id'\ntR."
JSON_NEWLINE_TAIL = "\\nsystem\\n(S'id'\\ntR."


def _categories(value: str, carrier: str) -> list[str]:
    if carrier == "query":
        request = SyncMockGuardRequest(query_params={"sig": value})
    else:
        body = json.dumps({"sig": value}).encode()
        request = SyncMockGuardRequest(
            method="POST",
            headers={
                "content-type": "application/json",
                "content-length": str(len(body)),
            },
            body_content=body,
        )
    return sorted(
        (detect_penetration_attempt(request, SyncSecurityConfig())).threat_categories
    )


def _flagged(value: str, carrier: str) -> bool:
    return "deserialization" in _categories(value, carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("neighbour", PRINTABLE, ids=repr)
@pytest.mark.parametrize("literal", LITERALS)
def test_the_left_neighbour_table_flags_wherever_v440_flagged(
    literal: str, neighbour: str, carrier: str
) -> None:
    clean_bare = neighbour in LETTERS_AND_DIGITS or neighbour == "+"
    assert _flagged(f"x{neighbour}{literal}", carrier) is not clean_bare
    assert _flagged(f"x{neighbour}{literal}{NEWLINE_TAIL}", carrier)
    assert _flagged(f"x{neighbour}{literal}{JSON_NEWLINE_TAIL}", carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("neighbour", PRINTABLE, ids=repr)
@pytest.mark.parametrize("literal", LITERALS)
def test_the_right_neighbour_table_flags_wherever_v440_flagged(
    literal: str, neighbour: str, carrier: str
) -> None:
    assert _flagged(f"{literal}{neighbour}y", carrier)
    assert _flagged(f"{literal}{neighbour}y{NEWLINE_TAIL}", carrier)
    assert _flagged(f"{literal}\n{neighbour}y", carrier)
    assert _flagged(f"{literal}\\n{neighbour}y", carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("right", PRINTABLE, ids=repr)
@pytest.mark.parametrize("left", ["/", "-", "_", ".", "+", "a", "7"])
@pytest.mark.parametrize("literal", LITERALS)
def test_the_left_and_right_neighbours_together_decide_a_bare_literal(
    literal: str, left: str, right: str, carrier: str
) -> None:
    touched_by_a_letter_or_digit = right in LETTERS_AND_DIGITS
    clean = left in LETTERS_AND_DIGITS or left == "+"
    clean = clean or (left in "/-_." and touched_by_a_letter_or_digit)
    # a whitespace after the name flags it, a trailing one included: the raw view
    # keeps it where the processed views strip it
    clean = clean and right not in string.whitespace
    assert _flagged(f"{left}{literal}{right}", carrier) is not clean


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("literal", LITERALS)
@pytest.mark.parametrize(
    "shape",
    [
        "x/{literal}",
        "x/{literal}/",
        "/{literal}/x",
        "/{literal}/",
        "x.{literal}",
        "x-{literal}",
        "x_{literal}",
        "{literal} ",
        " {literal}",
        "x/{literal}/y",
    ],
)
def test_a_bare_literal_delimited_on_both_sides_is_a_probe(
    shape: str, literal: str, carrier: str
) -> None:
    assert _flagged(shape.format(literal=literal), carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("literal", LITERALS)
@pytest.mark.parametrize(
    "shape",
    [
        "x+{literal}/",
        "xa{literal}/",
        "x1{literal}/",
        "x/{literal}y",
        "x-{literal}y",
        "x_{literal}1",
        "x.{literal}y",
    ],
)
def test_a_bare_literal_touched_by_the_alphabet_of_an_opaque_value_is_clean(
    shape: str, literal: str, carrier: str
) -> None:
    assert not _flagged(shape.format(literal=literal), carrier)
