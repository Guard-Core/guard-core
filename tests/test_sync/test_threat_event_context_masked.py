import json
from collections.abc import Callable

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers.suspatterns_handler import (
    SusPatternsManager,
    sus_patterns_handler,
)
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
SCRIPT = "<script>alert(1)</script>"


@pytest.fixture
def sent(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, object]]:
    sus_patterns_handler.configure(SyncSecurityConfig())
    events: list[dict[str, object]] = []

    def capture(self: SusPatternsManager, **fields: object) -> None:
        fields.pop("consumer_fields", None)
        events.append(fields)

    monkeypatch.setattr(SusPatternsManager, "_send_pattern_event", capture)
    return events


def _json_key_request() -> SyncMockGuardRequest:
    body = json.dumps({CREDENTIAL + SCRIPT: 1}).encode()
    return SyncMockGuardRequest(
        method="POST",
        body_content=body,
        headers={"content-type": "application/json", "content-length": str(len(body))},
    )


def _header_request() -> SyncMockGuardRequest:
    return SyncMockGuardRequest(headers={f"X-{CREDENTIAL}": SCRIPT})


@pytest.mark.parametrize(
    "make_request", [_json_key_request, _header_request], ids=["json-key", "header"]
)
def test_the_pattern_event_of_a_flagged_name_holds_no_credential(
    make_request: Callable[[], SyncMockGuardRequest], sent: list[dict[str, object]]
) -> None:
    result = detect_penetration_attempt(make_request(), SyncSecurityConfig())
    assert result.is_threat is True
    assert sent
    for event in sent:
        assert CREDENTIAL not in str(event["reason"])
        assert CREDENTIAL not in str(event["context"])
    assert any("[REDACTED]" in str(event["context"]) for event in sent)


def test_the_detector_still_receives_the_raw_context(
    monkeypatch: pytest.MonkeyPatch, sent: list[dict[str, object]]
) -> None:
    contexts: list[object] = []
    original: Callable[..., object] = SusPatternsManager.detect

    def spy(self: SusPatternsManager, *args: object, **kwargs: object) -> object:
        contexts.append(args[2] if len(args) > 2 else kwargs.get("context"))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(SusPatternsManager, "detect", spy)
    detect_penetration_attempt(_header_request(), SyncSecurityConfig())
    assert f"header:X-{CREDENTIAL}" in contexts
    assert all(CREDENTIAL not in str(event["context"]) for event in sent)


def test_an_ordinary_context_is_sent_unchanged(
    sent: list[dict[str, object]],
) -> None:
    request = SyncMockGuardRequest(headers={"X-Custom": SCRIPT})
    result = detect_penetration_attempt(request, SyncSecurityConfig())
    assert result.is_threat is True
    assert {event["context"] for event in sent} == {"header:X-Custom"}
    assert {event["reason"] for event in sent} == {"Threat detected in header:X-Custom"}
