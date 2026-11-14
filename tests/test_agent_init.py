import logging
from collections.abc import Callable

import pytest

from guard_core.adapter_support import initialize_agent_handler
from guard_core.exceptions import AgentPackageNotInstalledError
from guard_core.models import SecurityConfig

LOGGER_NAME = "guard_core.test_agent_init"
INSTALL = "pip install some-adapter[agent]"


class _Handler:
    def __init__(self, agent_config: object) -> None:
        self.agent_config = agent_config


ErrorHook = Callable[[str, BaseException, dict[str, object]], None]


def _config(
    agent_strict: bool = False, on_error: ErrorHook | None = None
) -> SecurityConfig:
    return SecurityConfig(
        enable_agent=True,
        agent_api_key="k" * 24,
        agent_project_id="p",
        agent_strict=agent_strict,
        on_error=on_error,
    )


def _loads(handler_class: type[_Handler]) -> Callable[[], type[_Handler]]:
    return lambda: handler_class


def _raises(exc: Exception) -> Callable[[], type[_Handler]]:
    def load() -> type[_Handler]:
        raise exc

    return load


def test_agent_disabled_builds_nothing_and_is_not_degraded() -> None:
    config = SecurityConfig(enable_agent=False)
    logger = logging.getLogger(LOGGER_NAME)
    assert initialize_agent_handler(config, logger, _loads(_Handler), INSTALL) == (
        None,
        False,
    )


def test_agent_built_when_enabled(caplog: pytest.LogCaptureFixture) -> None:
    logger = logging.getLogger(LOGGER_NAME)
    with caplog.at_level(logging.INFO, logger=LOGGER_NAME):
        handler, degraded = initialize_agent_handler(
            _config(), logger, _loads(_Handler), INSTALL
        )
    assert isinstance(handler, _Handler)
    assert degraded is False
    assert "Guard Agent initialized successfully" in caplog.text


def test_missing_package_is_logged_with_the_install_hint_and_degrades(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stages: list[tuple[str, BaseException]] = []
    config = _config(on_error=lambda stage, exc, ctx: stages.append((stage, exc)))
    error = AgentPackageNotInstalledError("guard-agent")
    logger = logging.getLogger(LOGGER_NAME)
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        result = initialize_agent_handler(config, logger, _raises(error), INSTALL)
    assert result == (None, True)
    assert stages == [("agent_init", error)]
    assert f"Install with: {INSTALL}" in caplog.text
    assert "Continuing without agent functionality" in caplog.text


def test_other_failure_is_logged_and_degrades(
    caplog: pytest.LogCaptureFixture,
) -> None:
    stages: list[str] = []
    config = _config(on_error=lambda stage, exc, ctx: stages.append(stage))
    logger = logging.getLogger(LOGGER_NAME)
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        result = initialize_agent_handler(
            config, logger, _raises(RuntimeError("boom")), INSTALL
        )
    assert result == (None, True)
    assert stages == ["agent_init"]
    assert "Failed to initialize Guard Agent: boom" in caplog.text


def test_unusable_agent_config_degrades() -> None:
    stages: list[BaseException] = []
    config = SecurityConfig.model_construct(
        enable_agent=True,
        agent_api_key=None,
        on_error=lambda stage, exc, ctx: stages.append(exc),
    )
    logger = logging.getLogger(LOGGER_NAME)
    result = initialize_agent_handler(config, logger, _loads(_Handler), INSTALL)
    assert result == (None, True)
    assert isinstance(stages[0], ValueError)


def test_strict_raises_and_still_fires_the_hook() -> None:
    stages: list[str] = []
    config = _config(
        agent_strict=True, on_error=lambda stage, exc, ctx: stages.append(stage)
    )
    logger = logging.getLogger(LOGGER_NAME)
    with pytest.raises(RuntimeError, match="boom"):
        initialize_agent_handler(config, logger, _raises(RuntimeError("boom")), INSTALL)
    assert stages == ["agent_init"]


def test_a_rejected_endpoint_is_logged_without_its_credentials(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = SecurityConfig(
        enable_agent=True,
        agent_api_key="k" * 24,
        agent_project_id="p",
        agent_endpoint="ftp://deploy:s3cretpw@agent.example.test/x",
    )
    logger = logging.getLogger(LOGGER_NAME)
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        result = initialize_agent_handler(config, logger, _loads(_Handler), INSTALL)
    assert result == (None, True)
    assert "s3cretpw" not in caplog.text
    assert "deploy" not in caplog.text
    assert "endpoint: Value error, Endpoint URL must use http or https" in caplog.text


def test_a_rejected_api_key_is_logged_without_its_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = SecurityConfig.model_construct(
        enable_agent=True, agent_api_key="shortkey", agent_project_id="p"
    )
    logger = logging.getLogger(LOGGER_NAME)
    with caplog.at_level(logging.WARNING, logger=LOGGER_NAME):
        result = initialize_agent_handler(config, logger, _loads(_Handler), INSTALL)
    assert result == (None, True)
    assert "shortkey" not in caplog.text
    assert "api_key: String should have at least 10 characters" in caplog.text
