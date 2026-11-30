import base64
import json
import random

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest


def _base64(rng: random.Random, size: int = 300) -> str:
    return base64.b64encode(bytes(rng.getrandbits(8) for _ in range(size))).decode()


def _planted_values() -> dict[str, str]:
    rng = random.Random("sensitive-names")
    return {
        "secret then plus": _base64(rng) + "sEcReT+" + _base64(rng),
        "shadow at the end": _base64(rng) + "xShAdOw",
        "password then equals at the end": _base64(rng) + "pAsSwOrD=",
        "id_rsa in base64url": _base64(rng).replace("+", "-") + "Xid_rsa",
        "secret between a slash and a plus": _base64(rng) + "/sEcReT+" + _base64(rng),
    }


async def _categories(request: MockGuardRequest) -> list[str]:
    result = await detect_penetration_attempt(request, SecurityConfig())
    return sorted(result.threat_categories)


def _in_body(value: str) -> MockGuardRequest:
    body = json.dumps({"sig": value}).encode()
    return MockGuardRequest(
        method="POST",
        headers={"content-type": "application/json", "content-length": str(len(body))},
        body_content=body,
    )


@pytest.mark.parametrize("name", list(_planted_values()))
async def test_a_sensitive_file_name_inside_an_opaque_value_stays_clean(
    name: str,
) -> None:
    value = _planted_values()[name]
    assert await _categories(_in_body(value)) == []
    assert await _categories(MockGuardRequest(query_params={"sig": value})) == []
    assert await _categories(MockGuardRequest(headers={"x-signature": value})) == []


async def test_a_traversal_step_toward_a_secret_file_is_still_flagged() -> None:
    value = "../../etc/shadow"
    assert await _categories(_in_body(value)) == ["dir_traversal"]
    assert await _categories(MockGuardRequest(query_params={"f": value})) == [
        "dir_traversal"
    ]
