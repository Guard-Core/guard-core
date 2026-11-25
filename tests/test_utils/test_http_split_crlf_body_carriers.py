import json
from urllib.parse import quote

import pytest

from guard_core.detection_result import DetectionResult
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

_LITERAL = "x\r\nSet-Cookie: a=b"
_ENCODED = "x%0d%0aSet-Cookie:%20a=b"
_BOUNDARY = "B0"


def _multipart(value: str) -> bytes:
    return (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="f"\r\n\r\n'
        f"{value}\r\n--{_BOUNDARY}--\r\n"
    ).encode()


def _carriers(value: str) -> dict[str, tuple[str, bytes]]:
    return {
        "json_field": ("application/json", json.dumps({"f": value}).encode()),
        "json_raw_crlf": ("application/json", f'{{"f":"{value}"}}'.encode()),
        "text_plain": ("text/plain", value.encode()),
        "octet_stream": ("application/octet-stream", value.encode()),
        "form_urlencoded": (
            "application/x-www-form-urlencoded",
            f"q={quote(value, safe='%')}".encode(),
        ),
        "multipart_text_part": (
            f"multipart/form-data; boundary={_BOUNDARY}",
            _multipart(value),
        ),
        "xml": ("application/xml", f"<a>{value}</a>".encode()),
    }


_CARRIER_NAMES = list(_carriers(_LITERAL))


async def _scan(content_type: str, body: bytes) -> DetectionResult:
    request = MockGuardRequest(
        method="POST",
        headers={"content-type": content_type, "content-length": str(len(body))},
        body_content=body,
    )
    return await detect_penetration_attempt(request, SecurityConfig())


@pytest.mark.parametrize("carrier", _CARRIER_NAMES)
@pytest.mark.parametrize("value", [_LITERAL, _ENCODED], ids=["literal", "encoded"])
async def test_crlf_response_splitting_is_flagged_in_every_body_carrier(
    carrier: str, value: str
) -> None:
    content_type, body = _carriers(value)[carrier]
    result = await _scan(content_type, body)
    assert result.is_threat is True
    assert "http_split" in result.threat_categories


@pytest.mark.parametrize("carrier", _CARRIER_NAMES)
async def test_a_body_without_a_crlf_is_not_flagged(carrier: str) -> None:
    content_type, body = _carriers("x Set-Cookie: a=b")[carrier]
    result = await _scan(content_type, body)
    assert "http_split" not in result.threat_categories
