import logging
import time
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Protocol

from guard_core.sync._utils.route_gate import route_template_event_fields
from guard_core.sync._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

logger = masking_tracebacks(logging.getLogger("guard_core"))

_IP_EXTRACTION_HANDLER_NAME = "ip_extraction"


def invoke_error_hook(
    hook: Callable[[str, BaseException, dict[str, object]], None] | None,
    stage: str,
    exc: BaseException,
    context: dict[str, object],
) -> None:
    if hook is None:
        return
    try:
        hook(stage, exc, context)
    except Exception as hook_error:
        logger.error(
            f"on_error hook raised while handling '{stage}': "
            f"{redacted_exception_text(hook_error)}"
        )


def get_pipeline_response_time(request: SyncGuardRequest | None) -> float | None:
    if request is None:
        return None
    pipeline_start = getattr(request.state, "_guard_pipeline_start", None)
    if not isinstance(pipeline_start, int | float):
        pipeline_start = time.monotonic()
        request.state._guard_pipeline_start = pipeline_start
    return time.monotonic() - pipeline_start


class _EventsEnabled(Protocol):
    @property
    def agent_enable_events(self) -> bool: ...


def agent_receives_events(event_bus: object, config: _EventsEnabled) -> bool:
    """True when an agent is attached to the bus and events are enabled; a bus
    without an ``agent_handler`` attribute has no agent."""
    agent_handler = getattr(event_bus, "agent_handler", None)
    return bool(agent_handler and config.agent_enable_events)


def send_agent_event(
    agent_handler: SyncAgentHandlerProtocol | None,
    event_type: str,
    ip_address: str,
    action_taken: str,
    reason: str,
    request: SyncGuardRequest | None = None,
    metadata: dict[str, object] | None = None,
    **kwargs: object,
) -> None:
    if not agent_handler:
        return

    try:
        endpoint = None
        method = None
        user_agent = None
        country = None

        if request:
            from guard_core.sync._utils.request_logging import (
                redact_endpoint_for_display,
                redact_header_value_for_display,
            )

            endpoint = redact_endpoint_for_display(
                str(request.url_path), None, None, None
            )
            method = request.method
            raw_user_agent = request.headers.get("User-Agent")
            user_agent = (
                redact_header_value_for_display(raw_user_agent, None, None, None)
                if raw_user_agent
                else raw_user_agent
            )

        from guard_core._pydantic_plugin_mute import get_telemetry_model

        SecurityEvent = get_telemetry_model("SecurityEvent")

        if request:
            kwargs = {**route_template_event_fields(request.state), **kwargs}
        decorator_type = kwargs.pop("decorator_type", None)
        rule_type = kwargs.pop("rule_type", None)
        metadata = {} if metadata is None else metadata
        if decorator_type is not None:
            metadata = {**metadata, "decorator_type": decorator_type}
        if rule_type is not None:
            metadata = {**metadata, "rule_type": rule_type}

        event = SecurityEvent(
            timestamp=datetime.now(timezone.utc),
            event_type=event_type,
            ip_address=ip_address,
            country=country,
            user_agent=user_agent,
            action_taken=action_taken,
            reason=reason,
            endpoint=endpoint,
            method=method,
            response_time=get_pipeline_response_time(request),
            decorator_type=decorator_type,
            rule_type=rule_type,
            handler_name=_IP_EXTRACTION_HANDLER_NAME,
            metadata=metadata,
            **kwargs,
        )

        agent_handler.send_event(event)
    except Exception as e:
        masking_tracebacks(logging.getLogger("guard_core.sync.utils")).error(
            f"Failed to send agent event: {redacted_exception_text(e)}"
        )
