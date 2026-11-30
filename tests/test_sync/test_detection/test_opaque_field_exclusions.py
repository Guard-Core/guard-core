import base64
import json
import random
from collections.abc import Mapping

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.decorators.base import RouteConfig
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest


def _signature_with_a_panel_path() -> str:
    rng = random.Random("signature")

    def chunk() -> str:
        raw = bytes(rng.getrandbits(8) for _ in range(90))
        return base64.b64encode(raw).decode()

    # A word between two slashes inside base64 is indistinguishable from a path.
    return chunk() + "/myvpn/" + chunk()


def _json_request(document: Mapping[str, object]) -> SyncMockGuardRequest:
    body = json.dumps(document).encode()
    return SyncMockGuardRequest(
        method="POST",
        headers={"content-type": "application/json", "content-length": str(len(body))},
        body_content=body,
    )


def _flagged(
    request: SyncMockGuardRequest,
    config: SyncSecurityConfig,
    route_config: RouteConfig | None = None,
) -> bool:
    return (detect_penetration_attempt(request, config, route_config)).is_threat


def test_a_signature_between_slashes_is_flagged_until_the_field_is_excluded() -> None:
    document = {"sig": _signature_with_a_panel_path(), "n": "ok"}
    assert _flagged(_json_request(document), SyncSecurityConfig()) is True
    excluded = SyncSecurityConfig(excluded_detection_body_fields={"sig"})
    assert _flagged(_json_request(document), excluded) is False


def test_an_excluded_field_does_not_exclude_its_sibling() -> None:
    excluded = SyncSecurityConfig(excluded_detection_body_fields={"sig"})
    document = {"sig": "AAAA", "n": "/myvpn/"}
    assert _flagged(_json_request(document), excluded) is True


@pytest.mark.parametrize("depth", [1, 2, 3])
def test_an_excluded_field_name_is_skipped_at_every_nesting_depth(
    depth: int,
) -> None:
    document: dict[str, object] = {"sig": _signature_with_a_panel_path()}
    for level in range(depth):
        document = {f"level{level}": document}
    excluded = SyncSecurityConfig(excluded_detection_body_fields={"sig"})
    assert _flagged(_json_request(document), SyncSecurityConfig()) is True
    assert _flagged(_json_request(document), excluded) is False


def test_an_excluded_query_parameter_is_not_scanned() -> None:
    value = _signature_with_a_panel_path()
    request = SyncMockGuardRequest(query_params={"sig": value})
    assert _flagged(request, SyncSecurityConfig()) is True
    excluded = SyncSecurityConfig(excluded_detection_params={"sig"})
    assert _flagged(request, excluded) is False
    sibling = SyncMockGuardRequest(query_params={"sig": "AAAA", "next": "/myvpn/"})
    assert _flagged(sibling, excluded) is True


def test_a_route_exclusion_skips_the_field_and_the_parameter() -> None:
    value = _signature_with_a_panel_path()
    route_config = RouteConfig()
    route_config.excluded_detection_body_fields = {"sig"}
    route_config.excluded_detection_params = {"sig"}
    config = SyncSecurityConfig()
    assert _flagged(_json_request({"sig": value}), config, route_config) is False
    request = SyncMockGuardRequest(query_params={"sig": value})
    assert _flagged(request, config, route_config) is False
    sibling = _json_request({"sig": "AAAA", "n": "/myvpn/"})
    assert _flagged(sibling, config, route_config) is True


def test_an_excluded_header_is_not_scanned() -> None:
    request = SyncMockGuardRequest(headers={"x-signature": "csubprocess" + "Zm9v" * 8})
    assert _flagged(request, SyncSecurityConfig()) is True
    excluded = SyncSecurityConfig(excluded_detection_headers={"x-signature"})
    assert _flagged(request, excluded) is False
    sibling = SyncMockGuardRequest(headers={"x-other": "csubprocess" + "Zm9v" * 8})
    assert _flagged(sibling, excluded) is True
