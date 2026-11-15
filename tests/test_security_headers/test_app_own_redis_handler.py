from collections.abc import AsyncIterator
from contextlib import AbstractContextManager
from unittest.mock import AsyncMock, MagicMock

import pytest

from guard_core._utils.app_managers import release_app
from guard_core._utils.app_scope import app_scope_of, in_app_scope
from guard_core.handlers.security_headers_handler import (
    SecurityHeadersManager,
    security_headers_manager,
)
from guard_core.models import SecurityConfig

CSP = {"default-src": ["'self'"]}


def _config(prefix: str) -> SecurityConfig:
    return SecurityConfig(
        enable_redis=True,
        redis_url="redis://127.0.0.1:1",
        redis_prefix=prefix,
        enable_agent=False,
        security_headers={"enabled": True},
    )


def _handler(config: SecurityConfig) -> MagicMock:
    handler = MagicMock()
    handler.config = config
    handler.get_key = AsyncMock(return_value=None)
    handler.set_key = AsyncMock()
    return handler


def _served(manager: SecurityHeadersManager) -> object:
    return manager.redis_handler


class _Apps:
    def __init__(self) -> None:
        self.first_config = _config("headers-first:")
        self.second_config = _config("headers-second:")
        self.first = _handler(self.first_config)
        self.second = _handler(self.second_config)
        app_scope_of(self.first_config).redis_handler = self.first
        app_scope_of(self.second_config).redis_handler = self.second

    def in_first(self) -> AbstractContextManager[None]:
        return in_app_scope(app_scope_of(self.first_config))

    def in_second(self) -> AbstractContextManager[None]:
        return in_app_scope(app_scope_of(self.second_config))


@pytest.fixture
async def apps() -> AsyncIterator[_Apps]:
    manager = security_headers_manager
    manager.csp_config = dict(CSP)
    yield _Apps()
    manager.csp_config = None
    vars(manager).pop("redis_handler", None)


async def test_two_live_apps_on_different_prefixes_write_through_their_own_handler(
    apps: _Apps,
) -> None:
    manager = security_headers_manager

    with apps.in_first():
        await manager._cache_configuration()
    with apps.in_second():
        await manager._cache_configuration()

    assert apps.first.set_key.await_count == 1
    assert apps.second.set_key.await_count == 1


async def test_two_live_apps_on_different_prefixes_read_through_their_own_handler(
    apps: _Apps,
) -> None:
    manager = security_headers_manager

    with apps.in_first():
        await manager._load_cached_config()
    with apps.in_second():
        await manager._load_cached_config()
        await manager._load_cached_config()

    assert apps.first.get_key.await_count == 3
    assert apps.second.get_key.await_count == 6


async def test_the_last_factory_to_build_does_not_take_the_handler_of_a_running_app(
    apps: _Apps,
) -> None:
    manager = security_headers_manager
    manager.redis_handler = apps.second

    with apps.in_first():
        assert manager.redis_handler is apps.first
    with apps.in_second():
        assert manager.redis_handler is apps.second


async def test_an_app_on_another_prefix_keeps_its_handler_after_the_first_is_released(
    apps: _Apps,
) -> None:
    manager = security_headers_manager
    manager.redis_handler = apps.first

    release_app(apps.first_config)

    with apps.in_second():
        assert manager.redis_handler is apps.second
        await manager._cache_configuration()
    assert apps.second.set_key.await_count == 1
    assert apps.first.set_key.await_count == 0
    assert manager.redis_handler is None


async def test_an_isolated_manager_keeps_the_handler_set_on_it(apps: _Apps) -> None:
    isolated = SecurityHeadersManager.isolated()
    own = _handler(_config("headers-isolated:"))
    isolated.redis_handler = own

    with apps.in_first():
        assert isolated.redis_handler is own
    assert SecurityHeadersManager.isolated().redis_handler is None


async def test_a_scope_without_a_handler_reads_none_like_bans_patterns_and_cloud(
    apps: _Apps,
) -> None:
    # Decided: the same descriptor serves bans, suspicious patterns and cloud, so an
    # app scope that holds no handler reads none, whatever was set by hand.
    manager = security_headers_manager
    manager.redis_handler = apps.first
    bare = _config("headers-bare:")

    with in_app_scope(app_scope_of(bare)):
        assert _served(manager) is None
    assert manager.kept_redis_handler() is apps.first
