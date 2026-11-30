import asyncio
import logging
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from guard_core.protocols.agent_protocol import AgentHandlerProtocol

# guard-agent's own default for the seconds a stop spends on its last flush: the
# last fallback for a handler that carries no config (AgentHandlerProtocol declares
# none) when the caller gives none either.
DEFAULT_HANDLER_STOP_SECONDS = 5.0
# What the rest of a stop (cancelling the loops, closing the transport) may take
# beyond that flush.
HANDLER_STOP_MARGIN_SECONDS = 1.0


class StopOverrun(NamedTuple):
    """A handler whose stop was abandoned, with the bound it was given."""

    handler: "AgentHandlerProtocol"
    seconds: float


def stop_bound_of(
    handler: "AgentHandlerProtocol", fallback_seconds: float | None = None
) -> float:
    """The handler's own `config.stop_timeout`, else the caller's fallback, else the
    engine's default, plus the margin."""
    configured = getattr(getattr(handler, "config", None), "stop_timeout", None)
    for seconds in (configured, fallback_seconds):
        if (
            isinstance(seconds, (int, float))
            and not isinstance(seconds, bool)
            and seconds > 0
        ):
            return seconds + HANDLER_STOP_MARGIN_SECONDS
    return DEFAULT_HANDLER_STOP_SECONDS + HANDLER_STOP_MARGIN_SECONDS


async def stop_within_its_bound(
    handler: "AgentHandlerProtocol",
    logger: logging.Logger,
    fallback_seconds: float | None = None,
    report_overruns: bool = True,
) -> StopOverrun | None:
    """Stop one handler, abandoning a stop that outlasts its bound so the handlers
    after it still stop. Returns the overrun, or None when the stop finished. The
    warning is logged here unless the caller reports overruns itself."""
    bound = stop_bound_of(handler, fallback_seconds)
    try:
        await asyncio.wait_for(handler.stop(), bound)
    except asyncio.TimeoutError:
        if report_overruns:
            logger.warning(
                "The guard agent did not finish stopping within %.1f s at shutdown: "
                "the events it still held are dropped",
                bound,
            )
        return StopOverrun(handler, bound)
    return None
