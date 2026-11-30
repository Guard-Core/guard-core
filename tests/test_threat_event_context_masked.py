import json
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
SCRIPT = "<script>alert(1)</script>"


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    sus_patterns_handler.configure(SecurityConfig())
    events: list[dict[str, object]] = []

    async def capture(self: SusPatternsManager, **fields: object) -> None:
        fields.pop("consumer_fields", None)
        events.append(fields)

    monkeypatch.setattr(SusPatternsManager, "_send_pattern_event", capture)
    return events


def _json_key_request() -> MockGuardRequest:
    body = json.dumps({CREDENTIAL + SCRIPT: 1}).encode()
    return MockGuardRequest(
        method="POST",
        body_content=body,
        headers={"content-type": "application/json", "content-length": str(len(body))},
    )


def _header_request() -> MockGuardRequest:
    return MockGuardRequest(headers={f"X-{CREDENTIAL}": SCRIPT})


@pytest.mark.parametrize(
    "make_request", [_json_key_request, _header_request], ids=["json-key", "header"]
)
async def test_the_pattern_event_of_a_flagged_name_holds_no_credential(
    make_request: Callable[[], MockGuardRequest], sent: list[dict[str, object]]
) -> None:
    result = await detect_penetration_attempt(make_request(), SecurityConfig())
    assert result.is_threat is True
    assert sent
    for event in sent:
        assert CREDENTIAL not in str(event["reason"])
        assert CREDENTIAL not in str(event["context"])
    assert any("[REDACTED]" in str(event["context"]) for event in sent)


async def test_the_detector_still_receives_the_raw_context(
    monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, object]]
) -> None:
    contexts: list[object] = []
    original: Callable[..., Awaitable[object]] = SusPatternsManager.detect

    async def spy(self: SusPatternsManager, *args: object, **kwargs: object) -> object:
        contexts.append(args[2] if len(args) > 2 else kwargs.get("context"))
        return await original(self, *args, **kwargs)

    monkeypatch.setattr(SusPatternsManager, "detect", spy)
    await detect_penetration_attempt(_header_request(), SecurityConfig())
    assert f"header:X-{CREDENTIAL}" in contexts
    assert all(CREDENTIAL not in str(event["context"]) for event in sent)


async def test_an_ordinary_context_is_sent_unchanged(
    sent: list[dict[str, object]],
) -> None:
    request = MockGuardRequest(headers={"X-Custom": SCRIPT})
    result = await detect_penetration_attempt(request, SecurityConfig())
    assert result.is_threat is True
    assert {event["context"] for event in sent} == {"header:X-Custom"}
    assert {event["reason"] for event in sent} == {"Threat detected in header:X-Custom"}
