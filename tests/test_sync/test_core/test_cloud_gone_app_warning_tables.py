import gc
import logging
from collections.abc import Iterator

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.app_managers import release_app
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.handlers import cloud_handler as cloud_module
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore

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


def _started_app(own_store: bool = False) -> SyncSecurityConfig:
    config = SyncSecurityConfig(
        enable_redis=False,
        enable_agent=False,
        cloud_ip_store=_Store() if own_store else None,
    )
    HandlerInitializer(config=config).initialize_redis_handlers()
    return config


def _warnings_of_the_app(
    config: SyncSecurityConfig, caplog: pytest.LogCaptureFixture
) -> int:
    caplog.clear()
    cloud_handler_for(config)._warn_unusable_cache("AWS", {"not-a-network"})
    return sum(_WARNING in record.getMessage() for record in caplog.records)


def test_two_live_apps_warn_once_each(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.WARNING)
    first = _started_app(own_store=True)
    second = _started_app(own_store=True)

    assert (
        _warnings_of_the_app(first, caplog),
        _warnings_of_the_app(second, caplog),
    ) == (1, 1)


def test_the_next_app_warns_after_the_first_was_released(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    first = _started_app()
    assert _warnings_of_the_app(first, caplog) == 1
    release_app(first)

    second = _started_app()

    assert _warnings_of_the_app(second, caplog) == 1


def test_the_next_app_warns_after_each_of_three_collected_apps(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.WARNING)
    warned = []
    for _ in range(3):
        first = _started_app()
        warned.append(_warnings_of_the_app(first, caplog))
        del first
        gc.collect()
        second = _started_app()
        warned.append(_warnings_of_the_app(second, caplog))
        release_app(second)

    assert warned == [1] * 6
