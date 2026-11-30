import logging
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol


class StopOverrun(NamedTuple):
    """A handler whose stop was abandoned, with the bound it was given."""

    handler: "SyncAgentHandlerProtocol"
    seconds: float


def stop_within_its_bound(
    handler: "SyncAgentHandlerProtocol",
    logger: logging.Logger,
    fallback_seconds: float | None = None,
    report_overruns: bool = True,
) -> StopOverrun | None:
    """Stop one handler. A blocking stop cannot be abandoned from the calling
    thread, so the sync tree has no bound and never reports an overrun: the handler's
    own `stop_timeout` limits its last flush."""
    handler.stop()
    return None
