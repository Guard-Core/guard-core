import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, TypeVar

from guard_core._security_config_field_validators import _without_inputs
from guard_core._security_config_fields import RequestT
from guard_core._utils.agent_events import invoke_error_hook
from guard_core.exceptions import AgentPackageNotInstalledError
from guard_core.models import SecurityConfig

if TYPE_CHECKING:
    from guard_agent import AgentConfig

Handler = TypeVar("Handler")


def initialize_agent_handler(
    config: SecurityConfig[RequestT],
    logger: logging.Logger,
    load_handler_class: Callable[[], Callable[["AgentConfig"], Handler]],
    install_command: str,
) -> tuple[Handler | None, bool]:
    """Build the agent handler an adapter holds, returning it and the degraded flag.

    ``load_handler_class`` imports guard-agent lazily and returns the handler class
    of the adapter's tree. A failure fires ``on_error`` with the stage
    ``agent_init`` and marks the agent degraded; ``agent_strict`` re-raises it,
    otherwise it is logged and the adapter continues without an agent.
    """
    if not config.enable_agent:
        return None, False
    try:
        agent_config = config.to_agent_config()
        handler_class = load_handler_class()
        if agent_config is None:
            raise ValueError(
                "Agent enabled but configuration is invalid. "
                "Check agent_api_key and other required fields."
            )
        handler = handler_class(agent_config)
    except AgentPackageNotInstalledError as exc:
        _report_agent_init_failure(
            config,
            logger,
            exc,
            "Agent enabled but guard-agent is not installed. "
            f"Install with: {install_command}",
        )
    except Exception as exc:
        _report_agent_init_failure(
            config,
            logger,
            exc,
            f"Failed to initialize Guard Agent: {_without_inputs(exc)}",
        )
    else:
        logger.info("Guard Agent initialized successfully")
        return handler, False
    return None, True


def _report_agent_init_failure(
    config: SecurityConfig[RequestT],
    logger: logging.Logger,
    exc: Exception,
    message: str,
) -> None:
    invoke_error_hook(config.on_error, "agent_init", exc, {})
    if config.agent_strict:
        raise exc
    logger.error(message)
    logger.warning("Continuing without agent functionality")
