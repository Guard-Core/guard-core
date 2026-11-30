import logging
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest

from guard_core._redis_exceptions import RedisConnectionError
from guard_core.exceptions import GuardRedisError
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig

PASSWORD = "S3cret" + "Pass"
URL = "redis://default:" + PASSWORD + "@cache.example.test:6379/0"
ERROR_TEXT = f"Error 111 connecting to {URL}. Connection refused."


def _manager() -> RedisManager:
    manager = RedisManager(
        SecurityConfig(enable_redis=True, redis_url="redis://x", redis_prefix="p:")
    )
    manager.agent_handler = AsyncMock()
    return manager


def _reasons(manager: RedisManager) -> list[str]:
    agent = manager.agent_handler
    assert isinstance(agent, AsyncMock)
    return [call.args[0].reason for call in agent.send_event.call_args_list]


async def test_a_failed_connect_reports_the_error_without_the_url_password(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    manager = _manager()
    client = Mock(
        ping=AsyncMock(side_effect=RuntimeError(ERROR_TEXT)), aclose=AsyncMock()
    )
    monkeypatch.setattr(
        "guard_core.handlers.redis_handler._build_redis_client",
        lambda *args, **kwargs: client,
    )
    with caplog.at_level(logging.ERROR):
        with pytest.raises(GuardRedisError):
            await manager.initialize()
    (reason,) = _reasons(manager)
    assert reason.startswith("Redis connection failed: Error 111 connecting to")
    assert PASSWORD not in reason
    assert PASSWORD not in caplog.text


async def test_a_connection_error_on_an_operation_reports_it_masked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = _manager()
    with caplog.at_level(logging.ERROR):
        with pytest.raises(GuardRedisError):
            await manager._fail_on_connection_error(
                MagicMock(), RedisConnectionError(ERROR_TEXT)
            )
    (reason,) = _reasons(manager)
    assert reason.startswith("Redis operation failed: Error 111 connecting to")
    assert PASSWORD not in reason
    assert PASSWORD not in caplog.text


async def test_a_failed_safe_operation_reports_the_error_masked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    manager = _manager()
    with caplog.at_level(logging.ERROR):
        with pytest.raises(GuardRedisError):
            await manager._raise_operation_failure(ValueError(ERROR_TEXT), "_get")
    (reason,) = _reasons(manager)
    assert reason.startswith("Redis safe operation failed: Error 111 connecting to")
    assert PASSWORD not in reason
    assert PASSWORD not in caplog.text


async def test_an_error_without_a_secret_is_reported_unchanged() -> None:
    manager = _manager()
    with pytest.raises(GuardRedisError):
        await manager._raise_operation_failure(ValueError("mget exploded"), "_get")
    assert _reasons(manager) == ["Redis safe operation failed: mget exploded"]
