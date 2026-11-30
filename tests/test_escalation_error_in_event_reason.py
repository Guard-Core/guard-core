import logging
from unittest.mock import AsyncMock, patch

from guard_core.core.checks.helpers import escalate_identity_violation
from guard_core.core.events.event_types import EVENT_IP_BAN_FAILED
from guard_core.decorators import SecurityDecorator
from guard_core.models import SecurityConfig
from tests.conftest import MockGuardRequest
from tests.test_core.conftest import build_middleware

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA


async def _escalation_reasons(error: Exception) -> list[str]:
    config = SecurityConfig(enable_redis=False)
    middleware = build_middleware(config, SecurityDecorator(config))
    request = MockGuardRequest(path="/x", client_host="203.0.113.62")
    with patch(
        "guard_core.core.checks.helpers.get_cached_detection_result",
        new=AsyncMock(side_effect=error),
    ):
        await escalate_identity_violation(
            middleware,
            config,
            AsyncMock(),
            request,
            "203.0.113.62",
            logging.getLogger("wp_m3"),
            "identity",
            frozenset(),
            "violation",
            "trigger",
        )
    calls = middleware.event_bus.send_middleware_event.call_args_list
    assert [call.kwargs["event_type"] for call in calls] == [EVENT_IP_BAN_FAILED]
    return [str(call.kwargs["reason"]) for call in calls]


async def test_an_error_that_quotes_request_text_reaches_the_reason_masked() -> None:
    (reason,) = await _escalation_reasons(
        RuntimeError(f"cannot decode {CREDENTIAL} with password=hunter2")
    )
    assert reason.startswith("Escalation ban failed for 203.0.113.62: cannot decode ")
    assert CREDENTIAL not in reason
    assert "hunter2" not in reason


async def test_an_error_without_request_text_reaches_the_reason_unchanged() -> None:
    (reason,) = await _escalation_reasons(RuntimeError("connection refused"))
    assert reason == "Escalation ban failed for 203.0.113.62: connection refused"
