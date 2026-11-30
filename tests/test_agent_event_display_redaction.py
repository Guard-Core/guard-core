import logging
from unittest.mock import AsyncMock, MagicMock

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import extract_client_ip, send_agent_event
from tests.conftest import MockGuardRequest

SECRET = "sk_" + "live_" + "abcdefghijklmnopqrstuvwxyz"
EMAIL = "subject_a@example.test"


async def _event(
    path: str, user_agent: str | None = "probe"
) -> tuple[str | None, str | None, str]:
    agent = AsyncMock()
    headers = {} if user_agent is None else {"User-Agent": user_agent}
    request = MockGuardRequest(path=path, headers=headers)
    await send_agent_event(agent, "e", "203.0.113.9", "a", "r", request=request)
    sent = agent.send_event.call_args[0][0]
    return sent.endpoint, sent.user_agent, sent.method


@pytest.mark.parametrize(
    "path,hidden",
    [
        (f"/users/{EMAIL}/profile", EMAIL),
        ("/x;api_key=hunter2value", "hunter2value"),
        (f"/files/{SECRET}", SECRET),
    ],
)
async def test_the_event_endpoint_gets_the_display_redaction(
    path: str, hidden: str
) -> None:
    endpoint, _, _ = await _event(path)
    assert endpoint is not None
    assert hidden not in endpoint
    assert "[REDACTED]" in endpoint


async def test_a_credential_in_the_event_user_agent_is_masked() -> None:
    _, user_agent, _ = await _event("/x", f"probe/1.0 token {SECRET}")
    assert user_agent == "probe/1.0 token [REDACTED]"


async def test_an_ordinary_event_is_unchanged() -> None:
    assert await _event("/api/v1/users/42", "probe/1.0") == (
        "/api/v1/users/42",
        "probe/1.0",
        "GET",
    )
    assert (await _event("/a", None))[1] is None


async def test_the_malformed_forwarded_for_record_and_event_carry_no_credential(
    caplog: pytest.LogCaptureFixture,
) -> None:
    peer = "10.7.7.5"
    config = SecurityConfig(enable_redis=False, trusted_proxies=[peer])
    agent = MagicMock()
    agent.send_event = AsyncMock()
    request = MockGuardRequest(
        path="/x", client_host=peer, headers={"X-Forwarded-For": SECRET}
    )
    with caplog.at_level(logging.DEBUG):
        await extract_client_ip(request, config, agent)
    event = agent.send_event.await_args.args[0]
    assert event.action_taken == "malformed_forwarded_for"
    assert SECRET not in event.reason
    assert [r.getMessage() for r in caplog.records if SECRET in r.getMessage()] == []
    assert "[REDACTED]" in event.reason


async def test_the_spoofed_forwarded_for_record_and_event_carry_no_credential(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = SecurityConfig(enable_redis=False, trusted_proxies=["10.0.0.5"])
    agent = MagicMock()
    agent.send_event = AsyncMock()
    request = MockGuardRequest(
        path="/x",
        client_host="93.184.216.77",
        headers={"X-Forwarded-For": f"203.0.113.7, {SECRET}"},
    )
    with caplog.at_level(logging.DEBUG):
        await extract_client_ip(request, config, agent)
    event = agent.send_event.await_args.args[0]
    assert event.action_taken == "spoofing_detected"
    assert SECRET not in event.reason
    assert [r.getMessage() for r in caplog.records if SECRET in r.getMessage()] == []
