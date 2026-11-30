from unittest.mock import MagicMock, patch

import pytest

from guard_core.core.events.logfire_handler import LogfireHandler


@pytest.fixture
def config() -> MagicMock:
    return MagicMock(logfire_service_name="guard-core-test")


async def test_health_check_true_when_available(config: MagicMock) -> None:
    with patch("guard_core.core.events.logfire_handler._logfire_available", True):
        handler = LogfireHandler(config)
        assert await handler.health_check() is True


async def test_health_check_false_when_unavailable() -> None:
    with patch("guard_core.core.events.logfire_handler._logfire_available", False):
        handler = LogfireHandler(MagicMock())
        assert await handler.health_check() is False


async def test_noop_when_logfire_unavailable(config: MagicMock) -> None:
    with patch("guard_core.core.events.logfire_handler._logfire_available", False):
        handler = LogfireHandler(config)
        await handler.send_event(MagicMock())
        await handler.send_metric(MagicMock())
        await handler.start()
        await handler.stop()


async def test_get_dynamic_rules_returns_none(config: MagicMock) -> None:
    handler = LogfireHandler(config)
    assert await handler.get_dynamic_rules() is None


async def test_send_event_creates_span(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_cm = MagicMock()
        mock_cm.__enter__ = MagicMock(return_value=None)
        mock_cm.__exit__ = MagicMock(return_value=False)
        mock_lf.span.return_value = mock_cm

        handler = LogfireHandler(config)
        event = MagicMock()
        event.event_type = "penetration_attempt"
        event.ip_address = "1.2.3.4"
        event.action_taken = "blocked"
        event.reason = "test"
        event.endpoint = "/test"
        event.method = "GET"
        event.status_code = 403

        await handler.send_event(event)
        mock_lf.span.assert_called_once()
        call_kwargs = mock_lf.span.call_args[1]
        assert call_kwargs["event_type"] == "penetration_attempt"


async def test_send_metric_records(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        handler = LogfireHandler(config)
        metric = MagicMock()
        metric.metric_type = "response_time"
        metric.value = 0.5
        metric.endpoint = "/test"
        metric.tags = {"method": "GET"}

        await handler.send_metric(metric)
        mock_lf.info.assert_called_once()
        call_args = mock_lf.info.call_args
        assert call_args.args[0] == "guard.metric.response_time"
        assert call_args.kwargs["value"] == 0.5
        assert call_args.kwargs["endpoint"] == "/test"
        assert call_args.kwargs["method"] == "GET"


async def test_start_configures_logfire_when_not_already_initialized(
    config: MagicMock,
) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        handler = LogfireHandler(config)
        await handler.start()
        mock_lf.configure.assert_called_once_with(service_name="guard-core-test")
        assert handler._configured_by_guard is True


async def test_start_does_not_get_stuck_after_a_failed_configure_call(
    config: MagicMock,
) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        mock_lf.configure.side_effect = RuntimeError("simulated configure failure")
        handler = LogfireHandler(config)

        with pytest.raises(RuntimeError, match="simulated configure failure"):
            await handler.start()

        assert handler._started is False
        assert handler._configured_by_guard is False


async def test_start_retries_after_a_failed_configure_call(
    config: MagicMock,
) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        mock_lf.configure.side_effect = [
            RuntimeError("simulated transient configure failure"),
            None,
        ]
        handler = LogfireHandler(config)

        with pytest.raises(RuntimeError, match="simulated transient configure"):
            await handler.start()

        await handler.start()

        assert mock_lf.configure.call_count == 2
        assert handler._started is True
        assert handler._configured_by_guard is True


async def test_start_does_not_reconfigure_when_already_initialized(
    config: MagicMock,
) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = True
        handler = LogfireHandler(config)
        await handler.start()
        mock_lf.configure.assert_not_called()
        assert handler._configured_by_guard is False


async def test_start_already_initialized_logs_warning_naming_ignored_service_name(
    config: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    import logging

    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = True
        handler = LogfireHandler(config)
        with caplog.at_level(logging.WARNING, logger="guard_core"):
            await handler.start()

    messages = [r.getMessage() for r in caplog.records]
    assert any("already configured" in m and "guard-core-test" in m for m in messages)


async def test_start_is_idempotent_on_repeated_calls(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        handler = LogfireHandler(config)
        await handler.start()
        await handler.start()
        mock_lf.configure.assert_called_once_with(service_name="guard-core-test")


async def test_stop_shuts_down_only_when_configured_by_guard(
    config: MagicMock,
) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        handler = LogfireHandler(config)
        await handler.start()
        await handler.stop()
        mock_lf.force_flush.assert_called_once()
        mock_lf.shutdown.assert_not_called()
        assert handler._configured_by_guard is False
        assert handler._started is False


async def test_stop_does_not_shut_down_when_borrowed(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = True
        handler = LogfireHandler(config)
        await handler.start()
        await handler.stop()
        mock_lf.shutdown.assert_not_called()
        assert handler._started is False


async def test_stop_is_idempotent(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        mock_lf.DEFAULT_LOGFIRE_INSTANCE.config._initialized = False
        handler = LogfireHandler(config)
        await handler.start()
        await handler.stop()
        await handler.stop()
        mock_lf.force_flush.assert_called_once()
        mock_lf.shutdown.assert_not_called()


async def test_stop_before_start_is_safe(config: MagicMock) -> None:
    with (
        patch("guard_core.core.events.logfire_handler._logfire_available", True),
        patch("guard_core.core.events.logfire_handler.logfire") as mock_lf,
    ):
        handler = LogfireHandler(config)
        await handler.stop()
        mock_lf.shutdown.assert_not_called()
        assert handler._started is False


async def test_flush_buffer_and_initialize_redis_and_stop_noop(
    config: MagicMock,
) -> None:
    handler = LogfireHandler(config)
    await handler.flush_buffer()
    await handler.initialize_redis(MagicMock())
    await handler.stop()


def test_import_error_branch() -> None:
    import importlib
    import sys

    module_name = "guard_core.core.events.logfire_handler"
    original = sys.modules.get(module_name)
    sys.modules.pop(module_name, None)
    sys.modules.pop("logfire", None)

    real_import = __import__

    def block_logfire(
        name: str,
        globals: dict[str, object] | None = None,
        locals: dict[str, object] | None = None,
        fromlist: list[str] | None = None,
        level: int = 0,
    ) -> object:
        if name == "logfire":
            raise ImportError("logfire not installed")
        return real_import(name, globals, locals, fromlist or [], level)

    try:
        with patch("builtins.__import__", side_effect=block_logfire):
            mod = importlib.import_module(module_name)
            assert mod._logfire_available is False
    finally:
        sys.modules.pop(module_name, None)
        if original is not None:
            sys.modules[module_name] = original
            importlib.reload(original)
        else:
            importlib.import_module(module_name)
