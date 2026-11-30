import base64
import json
import random

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest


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


def _categories(request: SyncMockGuardRequest) -> list[str]:
    result = detect_penetration_attempt(request, SyncSecurityConfig())
    return sorted(result.threat_categories)


def _in_body(value: str) -> SyncMockGuardRequest:
    body = json.dumps({"sig": value}).encode()
    return SyncMockGuardRequest(
        method="POST",
        headers={"content-type": "application/json", "content-length": str(len(body))},
        body_content=body,
    )


@pytest.mark.parametrize("name", list(_planted_values()))
def test_a_sensitive_file_name_inside_an_opaque_value_stays_clean(
    name: str,
) -> None:
    value = _planted_values()[name]
    assert _categories(_in_body(value)) == []
    assert _categories(SyncMockGuardRequest(query_params={"sig": value})) == []
    assert _categories(SyncMockGuardRequest(headers={"x-signature": value})) == []


def test_a_traversal_step_toward_a_secret_file_is_still_flagged() -> None:
    value = "../../etc/shadow"
    assert _categories(_in_body(value)) == ["dir_traversal"]
    assert _categories(SyncMockGuardRequest(query_params={"f": value})) == [
        "dir_traversal"
    ]
