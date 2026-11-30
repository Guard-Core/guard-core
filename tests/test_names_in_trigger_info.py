import json
from collections.abc import Callable

import pytest

from guard_core.core.checks.factory import build_default_pipeline
from guard_core.decorators import SecurityDecorator
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest
from tests.test_core.conftest import build_middleware

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
TOKEN = "aB3dE5gH7jK9" + "mN1pQ3sT5"
SCRIPT = "<script>alert(1)</script>"


async def _trigger_of(request: MockGuardRequest) -> str:
    result = await detect_penetration_attempt(request, SecurityConfig())
    assert result.is_threat is True
    return result.trigger_info


def _body_request(body: bytes, content_type: str) -> MockGuardRequest:
    return MockGuardRequest(
        method="POST",
        body_content=body,
        headers={"content-type": content_type, "content-length": str(len(body))},
    )


def _multipart(name: str, value: str) -> bytes:
    return (
        f'--B0\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'
        f"{value}\r\n--B0--\r\n"
    ).encode()


_PROTO_NAME = f"__proto__[{CREDENTIAL}]"
_MULTIPART = "multipart/form-data; boundary=B0"
_FORM = "application/x-www-form-urlencoded"
_JSON = "application/json"


@pytest.mark.parametrize(
    ("make_request", "carrier"),
    [
        (
            lambda: MockGuardRequest(headers={"X-" + CREDENTIAL: SCRIPT}),
            "Header 'X-[REDACTED]'",
        ),
        (
            lambda: MockGuardRequest(headers={"X-" + CREDENTIAL + "[$ne]": "a"}),
            "Header name 'X-[REDACTED][$ne]'",
        ),
        (
            lambda: _body_request(f"{_PROTO_NAME}=1".encode(), _FORM),
            "Form field name '__proto__[[REDACTED]]'",
        ),
        (
            lambda: _body_request(_multipart(_PROTO_NAME, "1"), _MULTIPART),
            "Multipart field name '__proto__[[REDACTED]]'",
        ),
        (
            lambda: _body_request(json.dumps({_PROTO_NAME: 1}).encode(), _JSON),
            "JSON key '__proto__[[REDACTED]]'",
        ),
        (
            lambda: _body_request(json.dumps({CREDENTIAL: SCRIPT}).encode(), _JSON),
            "Request body field '[REDACTED]'",
        ),
        (
            lambda: _body_request(f"{CREDENTIAL}={SCRIPT}".encode(), _FORM),
            "Request body field '[REDACTED]'",
        ),
        (
            lambda: _body_request(_multipart(CREDENTIAL, SCRIPT), _MULTIPART),
            "Request body field '[REDACTED]'",
        ),
    ],
    ids=[
        "header-value",
        "header-name",
        "form-name",
        "multipart-name",
        "json-key",
        "json-label",
        "form-label",
        "multipart-label",
    ],
)
async def test_a_credential_in_a_name_is_masked_in_trigger_info(
    make_request: Callable[[], MockGuardRequest], carrier: str
) -> None:
    trigger = await _trigger_of(make_request())
    assert CREDENTIAL not in trigger
    assert trigger.startswith(carrier)


async def test_a_name_that_is_an_email_is_masked() -> None:
    request = _body_request(json.dumps({EMAIL: SCRIPT}).encode(), _JSON)
    trigger = await _trigger_of(request)
    assert EMAIL not in trigger
    assert trigger.startswith("Request body field '[REDACTED]'")


async def test_an_email_inside_a_name_is_masked() -> None:
    body = _body_request(json.dumps({f"__proto__[{EMAIL}]": 1}).encode(), _JSON)
    trigger = await _trigger_of(body)
    assert EMAIL not in trigger
    assert trigger.startswith("JSON key '__proto__[[REDACTED]]'")


@pytest.mark.parametrize("name", [TOKEN, "shippingAddressLine1Value"])
async def test_a_long_name_with_no_known_shape_is_shown(name: str) -> None:
    request = _body_request(json.dumps({name: SCRIPT}).encode(), _JSON)
    assert (await _trigger_of(request)).startswith(f"Request body field '{name}'")


async def test_every_key_is_still_blanked_when_redact_keys_is_on() -> None:
    from guard_core._utils.body_json_scan import _scan_json_dict_entry_key

    hit = await _scan_json_dict_entry_key(
        _PROTO_NAME, set(), None, "203.0.113.7", "c", None, redact_keys=True
    )
    assert hit is not None
    assert hit[1].startswith("JSON key '[REDACTED]'")


async def test_a_sensitive_named_carrier_is_still_named() -> None:
    body = _body_request(json.dumps({"password": SCRIPT}).encode(), _JSON)
    assert (await _trigger_of(body)).startswith("Request body field 'password'")
    header = MockGuardRequest(headers={"Authorization": SCRIPT})
    assert (await _trigger_of(header)).startswith("Header 'Authorization'")
    session = MockGuardRequest(headers={"X-Session": SCRIPT})
    assert (await _trigger_of(session)).startswith("Header 'X-Session'")


async def test_an_ordinary_name_is_unchanged() -> None:
    body = _body_request(json.dumps({"comment": SCRIPT}).encode(), _JSON)
    assert (await _trigger_of(body)).startswith("Request body field 'comment'")
    header = MockGuardRequest(headers={"X-Custom": SCRIPT})
    assert (await _trigger_of(header)).startswith("Header 'X-Custom'")


async def test_the_penetration_event_reason_carries_the_masked_name() -> None:
    config = SecurityConfig(
        enable_redis=False,
        enable_rate_limiting=False,
        enable_penetration_detection=True,
        passive_mode=True,
    )
    middleware = build_middleware(config, SecurityDecorator(config))
    pipeline = build_default_pipeline(middleware)
    request = MockGuardRequest(
        path="/x",
        headers={"X-" + CREDENTIAL: SCRIPT},
        client_host="203.0.113.61",
    )
    await pipeline.execute(request)
    calls = middleware.event_bus.send_middleware_event.call_args_list
    texts = [
        str(call.kwargs.get("reason")) + str(call.kwargs.get("trigger_info"))
        for call in calls
    ]
    assert any("Header 'X-[REDACTED]'" in text for text in texts)
    assert all(CREDENTIAL not in text for text in texts)
