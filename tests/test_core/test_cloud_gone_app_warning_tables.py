import gc
import logging
from collections.abc import Iterator

import pytest

from guard_core._utils.app_managers import release_app
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.models import SecurityConfig

_WARNING = "Cached cloud IP ranges"


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> Iterator[None]:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False
    yield
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False


class _Store(InMemoryCloudIpStore):
    """A store of an app's own: it gives the app a manager of its own."""


async def _started_app(own_store: bool = False) -> SecurityConfig:
    config = SecurityConfig(
        enable_redis=False,
        enable_agent=False,
        cloud_ip_store=_Store() if own_store else None,
    )
    await HandlerInitializer(config=config).initialize_redis_handlers()
    return config


def _warnings_of_the_app(
    config: SecurityConfig, caplog: pytest.LogCaptureFixture
) -> int:
    caplog.clear()
    cloud_handler_for(config)._warn_unusable_cache("AWS", {"not-a-network"})
    return sum(_WARNING in record.getMessage() for record in caplog.records)


async def test_two_live_apps_warn_once_each(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    first = await _started_app(own_store=True)
    second = await _started_app(own_store=True)

    assert (
        _warnings_of_the_app(first, caplog),
        _warnings_of_the_app(second, caplog),
    ) == (1, 1)


async def test_the_next_app_warns_after_the_first_was_released(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    first = await _started_app()
    assert _warnings_of_the_app(first, caplog) == 1
    release_app(first)

    second = await _started_app()

    assert _warnings_of_the_app(second, caplog) == 1


async def test_the_next_app_warns_after_each_of_three_collected_apps(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    warned = []
    for _ in range(3):
        first = await _started_app()
        warned.append(_warnings_of_the_app(first, caplog))
        del first
        gc.collect()
        second = await _started_app()
        warned.append(_warnings_of_the_app(second, caplog))
        release_app(second)

    assert warned == [1] * 6
