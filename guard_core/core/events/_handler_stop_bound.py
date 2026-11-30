import asyncio
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from guard_core.protocols.agent_protocol import AgentHandlerProtocol

# guard-agent's own default for the seconds a stop spends on its last flush: the
# fallback for a handler that carries no config (AgentHandlerProtocol declares none).
DEFAULT_HANDLER_STOP_SECONDS = 5.0
# What the rest of a stop (cancelling the loops, closing the transport) may take
# beyond that flush.
HANDLER_STOP_MARGIN_SECONDS = 1.0


def stop_bound_of(handler: "AgentHandlerProtocol") -> float:
    configured = getattr(getattr(handler, "config", None), "stop_timeout", None)
    usable = (
        isinstance(configured, (int, float))
        and not isinstance(configured, bool)
        and configured > 0
    )
    seconds = configured if usable else DEFAULT_HANDLER_STOP_SECONDS
    return float(seconds) + HANDLER_STOP_MARGIN_SECONDS


async def stop_within_its_bound(
    handler: "AgentHandlerProtocol", logger: logging.Logger
) -> None:
    """Stop one handler, abandoning a stop that outlasts its own `stop_timeout` plus
    the margin, so the handlers after it still stop."""
    bound = stop_bound_of(handler)
    try:
        await asyncio.wait_for(handler.stop(), bound)
    except asyncio.TimeoutError:
        logger.warning(
            "The guard agent did not finish stopping within %.1f s at shutdown: "
            "the events it still held are dropped",
            bound,
        )
