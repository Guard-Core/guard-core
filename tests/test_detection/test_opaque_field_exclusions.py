import base64
import json
import random
from collections.abc import Mapping

import pytest

from guard_core.decorators.base import RouteConfig
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest


def _signature_with_a_panel_path() -> str:
    rng = random.Random("signature")

    def chunk() -> str:
        raw = bytes(rng.getrandbits(8) for _ in range(90))
        return base64.b64encode(raw).decode()

    # A word between two slashes inside base64 is indistinguishable from a path.
    return chunk() + "/myvpn/" + chunk()


def _json_request(document: Mapping[str, object]) -> MockGuardRequest:
    body = json.dumps(document).encode()
    return MockGuardRequest(
        method="POST",
        headers={"content-type": "application/json", "content-length": str(len(body))},
        body_content=body,
    )


async def _flagged(
    request: MockGuardRequest,
    config: SecurityConfig,
    route_config: RouteConfig | None = None,
) -> bool:
    return (await detect_penetration_attempt(request, config, route_config)).is_threat


async def test_a_signature_between_slashes_is_flagged_until_the_field_is_excluded() -> (
    None
):
    document = {"sig": _signature_with_a_panel_path(), "n": "ok"}
    assert await _flagged(_json_request(document), SecurityConfig()) is True
    excluded = SecurityConfig(excluded_detection_body_fields={"sig"})
    assert await _flagged(_json_request(document), excluded) is False


async def test_an_excluded_field_does_not_exclude_its_sibling() -> None:
    excluded = SecurityConfig(excluded_detection_body_fields={"sig"})
    document = {"sig": "AAAA", "n": "/myvpn/"}
    assert await _flagged(_json_request(document), excluded) is True


@pytest.mark.parametrize("depth", [1, 2, 3])
async def test_an_excluded_field_name_is_skipped_at_every_nesting_depth(
    depth: int,
) -> None:
    document: dict[str, object] = {"sig": _signature_with_a_panel_path()}
    for level in range(depth):
        document = {f"level{level}": document}
    excluded = SecurityConfig(excluded_detection_body_fields={"sig"})
    assert await _flagged(_json_request(document), SecurityConfig()) is True
    assert await _flagged(_json_request(document), excluded) is False


async def test_an_excluded_query_parameter_is_not_scanned() -> None:
    value = _signature_with_a_panel_path()
    request = MockGuardRequest(query_params={"sig": value})
    assert await _flagged(request, SecurityConfig()) is True
    excluded = SecurityConfig(excluded_detection_params={"sig"})
    assert await _flagged(request, excluded) is False
    sibling = MockGuardRequest(query_params={"sig": "AAAA", "next": "/myvpn/"})
    assert await _flagged(sibling, excluded) is True


async def test_a_route_exclusion_skips_the_field_and_the_parameter() -> None:
    value = _signature_with_a_panel_path()
    route_config = RouteConfig()
    route_config.excluded_detection_body_fields = {"sig"}
    route_config.excluded_detection_params = {"sig"}
    config = SecurityConfig()
    assert await _flagged(_json_request({"sig": value}), config, route_config) is False
    request = MockGuardRequest(query_params={"sig": value})
    assert await _flagged(request, config, route_config) is False
    sibling = _json_request({"sig": "AAAA", "n": "/myvpn/"})
    assert await _flagged(sibling, config, route_config) is True


async def test_an_excluded_header_is_not_scanned() -> None:
    request = MockGuardRequest(headers={"x-signature": "csubprocess" + "Zm9v" * 8})
    assert await _flagged(request, SecurityConfig()) is True
    excluded = SecurityConfig(excluded_detection_headers={"x-signature"})
    assert await _flagged(request, excluded) is False
    sibling = MockGuardRequest(headers={"x-other": "csubprocess" + "Zm9v" * 8})
    assert await _flagged(sibling, excluded) is True
