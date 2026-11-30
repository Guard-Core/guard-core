import logging
from collections.abc import Callable

from guard_core.exceptions import CallableShapeError, ResponseBodyUnavailableError
from guard_core.models import SyncSecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync._utils.response_prefetch import (
    ResponseBodyPrefetch,
)
from guard_core.sync._utils.sensitive_names import redacted_exception_text
from guard_core.sync.core.responses.modifier_view import (
    ModifierResponseView,
    body_gate,
    report_body_refused,
)
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

Modifier = Callable[[GuardResponse], GuardResponse]

_PREFETCH_INCOMPLETE = (
    "the bounded read did not return exactly the declared Content-Length bytes"
)


def _load_bounded_body(view: ModifierResponseView) -> bytes | None:
    state = view.__dict__
    response, method, cap = state["_gate_args"]
    config, prefetch, logger, agent_handler, request = state["_lazy"]
    refusal, declared = body_gate(response, method, cap)
    body = None
    if refusal is None:
        body = (prefetch or ResponseBodyPrefetch(response)).read(
            cap, config.body_read_timeout
        )
        if body is None or len(body) != declared:
            body, refusal = None, _PREFETCH_INCOMPLETE
    if body is not None:
        state["body"] = body
        return body
    state["_refusal"] = refusal
    report_body_refused(logger, config, agent_handler, request, refusal)
    return None


class LazyBodyResponseView(ModifierResponseView):
    """Sync engines read the bounded prefix on the first ``.body`` access: one call."""

    def __getattr__(self, name: str) -> object:
        state = self.__dict__
        if name != "body":
            return getattr(state["_real"], name)
        state["body_requested"] = True
        if state["_refusal"] is None:
            body = _load_bounded_body(self)
            if body is not None:
                return body
        raise ResponseBodyUnavailableError(state["_refusal"])


def apply_modifier_with_bounded_body(
    modifier: Modifier,
    response: GuardResponse,
    request: SyncGuardRequest,
    prefetch: ResponseBodyPrefetch | None,
    config: SyncSecurityConfig,
    logger: logging.Logger,
    agent_handler: SyncAgentHandlerProtocol | None,
) -> GuardResponse:
    view = LazyBodyResponseView(
        response,
        gate_args=(
            response,
            request.method,
            config.custom_response_modifier_max_body_bytes,
        ),
        record_writes=False,
    )
    view.__dict__["_lazy"] = (config, prefetch, logger, agent_handler, request)
    result: GuardResponse = view
    try:
        result = modifier(view)
    except CallableShapeError:
        raise
    except Exception as exc:
        logger.exception(
            "custom_response_modifier raised %s; returning unmodified response",
            redacted_exception_text(exc, config),
        )
    return response if result is view else result
