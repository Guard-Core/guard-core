import json

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

SINGLE_CASE_PADDING = "A" * 24
MIXED_CASE_PADDING = "Aa" * 12


async def _flagged(value: str, carrier: str) -> bool:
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
    return bool(
        (await detect_penetration_attempt(request, SecurityConfig())).threat_categories
    )


def _shapes(padding: str, bordered: str) -> list[str]:
    return [f"{padding}{bordered}", f"{padding}{bordered}{padding}"]


BORDERED = ["-MYVPN_", "-CPOSIX_", "-SSLVPN_", "_CSUBPROCESS-"]


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("bordered", BORDERED)
async def test_a_single_case_padding_is_no_token_so_a_bordered_upper_case_word_flags(
    bordered: str, carrier: str
) -> None:
    for value in _shapes(SINGLE_CASE_PADDING, bordered):
        assert await _flagged(value, carrier), value


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize("bordered", BORDERED)
async def test_a_mixed_case_padding_is_a_token_so_the_same_bordered_word_is_cleared(
    bordered: str, carrier: str
) -> None:
    for value in _shapes(MIXED_CASE_PADDING, bordered):
        assert not await _flagged(value, carrier), value


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize(
    "value",
    ["bz-cposix_ac", "x.bDz-cposix_ac", "cposixlpbAo590cmKAY6TS8xIS"],
)
async def test_a_pickle_literal_the_raw_view_sees_flags_where_the_decode_lost_it(
    value: str, carrier: str
) -> None:
    # v4.4.0 decoded the whole value as base64 in its processed view and lost the
    # literal; the engine also scans the raw text, where the literal stands
    assert await _flagged(value, carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
@pytest.mark.parametrize(
    "value",
    [
        "Sslvpn_gateway_production_eu",
        "How_to_configure_myvpn_client",
        "How-To-Configure-MyVPN-Client",
        "Deploy_SSLVPN_Gateway_Production",
        "user_Report_myvpn_access_2024",
        "Q3_Budget_Review_sslvpn_rollout",
    ],
)
async def test_a_readable_identifier_with_a_capital_is_inside_the_stated_residue(
    value: str, carrier: str
) -> None:
    # 22 or more characters of the token grammar and one uppercase letter: the value
    # is read as a token, so a word a hyphen or underscore borders is not flagged
    assert not await _flagged(value, carrier)


@pytest.mark.parametrize("carrier", ["query", "body"])
async def test_the_all_lower_case_identifier_keeps_the_neighbour_rule(
    carrier: str,
) -> None:
    assert await _flagged("how_to_configure_myvpn_client", carrier)
