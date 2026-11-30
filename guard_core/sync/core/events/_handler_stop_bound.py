import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol


def stop_within_its_bound(
    handler: "SyncAgentHandlerProtocol", logger: logging.Logger
) -> None:
    """Stop one handler. A blocking stop cannot be abandoned from the calling
    thread, so the sync tree has no bound: the handler's own `stop_timeout` limits
    its last flush."""
    handler.stop()
