from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock, patch

import pytest

from guard_core.core.events.event_types import (
    EVENT_DECORATOR_VIOLATION,
    EVENT_HTTPS_ENFORCED,
    EVENT_IP_BAN_FAILED,
    EVENT_PENETRATION_ATTEMPT,
)
from guard_core.core.events.middleware_events import SecurityEventBus
from guard_core.models import SecurityConfig
from tests.conftest import MockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
VALID_TRACEPARENT = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
EVENT_KINDS = [
    EVENT_PENETRATION_ATTEMPT,
    EVENT_IP_BAN_FAILED,
    EVENT_DECORATOR_VIOLATION,
    EVENT_HTTPS_ENFORCED,
]


async def _metadata_of_event(
    headers: dict[str, str], event_type: str = EVENT_PENETRATION_ATTEMPT
) -> dict[str, Any]:
    sent: list[Any] = []

    async def capture(event: object) -> None:
        sent.append(event)

    agent = SimpleNamespace(send_event=capture)
    config = cast(
        SecurityConfig,
        SimpleNamespace(
            agent_enable_events=True,
            log_sensitive_params=None,
            log_sensitive_body_fields=None,
            log_sensitive_headers=None,
        ),
    )
    bus = SecurityEventBus(agent_handler=cast(Any, agent), config=config)
    request = MockGuardRequest(path="/x", headers=headers)
    with patch(
        "guard_core.core.events.middleware_events.extract_client_ip",
        new=AsyncMock(return_value="203.0.113.7"),
    ):
        await bus.send_middleware_event(
            event_type=event_type,
            request=request,
            action_taken="blocked",
            reason="test",
        )
    assert len(sent) == 1
    metadata: dict[str, Any] = sent[0].metadata
    return metadata


@pytest.mark.parametrize("event_type", EVENT_KINDS)
async def test_a_valid_traceparent_is_forwarded_unchanged(event_type: str) -> None:
    metadata = await _metadata_of_event({"traceparent": VALID_TRACEPARENT}, event_type)
    assert metadata["traceparent"] == VALID_TRACEPARENT


@pytest.mark.parametrize("event_type", EVENT_KINDS)
@pytest.mark.parametrize(
    "bad",
    [
        VALID_TRACEPARENT + "-" + CREDENTIAL,
        VALID_TRACEPARENT + " " + EMAIL,
        CREDENTIAL,
        "garbage",
        "00-" + "0" * 32 + "-b7ad6b7169203331-01",
        "00-0af7651916cd43dd8448eb211c80319c-" + "0" * 16 + "-01",
        "ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        VALID_TRACEPARENT.upper(),
        "0-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
        VALID_TRACEPARENT + "\n",
    ],
)
async def test_a_traceparent_that_is_not_the_w3c_shape_is_dropped(
    bad: str, event_type: str
) -> None:
    metadata = await _metadata_of_event({"traceparent": bad}, event_type)
    assert "traceparent" not in metadata


@pytest.mark.parametrize("event_type", EVENT_KINDS)
async def test_a_tracestate_is_masked_before_it_is_forwarded(
    event_type: str,
) -> None:
    metadata = await _metadata_of_event(
        {
            "traceparent": VALID_TRACEPARENT,
            "tracestate": f"vendor=abc,note={CREDENTIAL},password=hunter2",
        },
        event_type,
    )
    assert CREDENTIAL not in metadata["tracestate"]
    assert "hunter2" not in metadata["tracestate"]
    assert metadata["tracestate"].startswith("vendor=abc")


async def test_an_ordinary_tracestate_is_forwarded_unchanged() -> None:
    metadata = await _metadata_of_event({"tracestate": "vendor=abc,other=def"})
    assert metadata["tracestate"] == "vendor=abc,other=def"
