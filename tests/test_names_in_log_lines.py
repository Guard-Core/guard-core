import json
import logging
from collections.abc import Awaitable, Callable

import pytest

from guard_core.handlers.suspatterns_handler import (
    SusPatternsManager,
    sus_patterns_handler,
)
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
_MULTIPART = "multipart/form-data; boundary=B0"


def _body_request(body: bytes, content_type: str) -> MockGuardRequest:
    return MockGuardRequest(
        method="POST",
        body_content=body,
        headers={"content-type": content_type, "content-length": str(len(body))},
    )


def _multipart(name: str) -> bytes:
    return (
        f'--B0\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n1\r\n--B0--\r\n'
    ).encode()


def _requests(name: str) -> dict[str, Callable[[], MockGuardRequest]]:
    return {
        "header-name": lambda: MockGuardRequest(headers={f"X-{name}[$ne]": "a"}),
        "form-name": lambda: _body_request(
            f"__proto__[{name}]=1".encode(), "application/x-www-form-urlencoded"
        ),
        "multipart-name": lambda: _body_request(
            _multipart(f"__proto__[{name}]"), _MULTIPART
        ),
        "json-key": lambda: _body_request(
            json.dumps({f"__proto__[{name}]": 1}).encode(), "application/json"
        ),
    }


@pytest.mark.parametrize("carrier", list(_requests("x")))
@pytest.mark.parametrize("secret", [CREDENTIAL, EMAIL], ids=["credential", "email"])
async def test_a_name_is_masked_in_the_log_line_of_a_flagged_request(
    carrier: str, secret: str, caplog: pytest.LogCaptureFixture
) -> None:
    request = _requests(secret)[carrier]()
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        result = await detect_penetration_attempt(request, SecurityConfig())
    assert result.is_threat is True
    lines = [r for r in caplog.messages if "Potential attack detected" in r]
    assert lines
    assert all(secret not in line for line in lines)
    assert any("[REDACTED]" in line for line in lines)
    assert secret not in result.trigger_info


@pytest.mark.parametrize("carrier", list(_requests("x")))
async def test_the_verdict_on_a_masked_name_equals_the_verdict_on_an_ordinary_one(
    carrier: str,
) -> None:
    masked = await detect_penetration_attempt(
        _requests(CREDENTIAL)[carrier](), SecurityConfig()
    )
    ordinary = await detect_penetration_attempt(
        _requests("ordinary")[carrier](), SecurityConfig()
    )
    assert (masked.is_threat, masked.threat_categories) == (
        ordinary.is_threat,
        ordinary.threat_categories,
    )
    assert masked.is_threat is True


async def test_the_detector_still_reads_the_raw_header_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sus_patterns_handler.configure(SecurityConfig())
    calls: list[dict[str, object]] = []
    original: Callable[..., Awaitable[object]] = SusPatternsManager.detect

    async def spy(self: SusPatternsManager, *args: object, **kwargs: object) -> object:
        calls.append(kwargs)
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(SusPatternsManager, "detect", spy)
    name = f"X-{CREDENTIAL}[$ne]"
    await detect_penetration_attempt(
        MockGuardRequest(headers={name: "a"}), SecurityConfig()
    )
    assert name in [call["content"] for call in calls]
