import ipaddress
import time
from unittest.mock import MagicMock

import pytest

from guard_core.models import SecurityConfig, SyncSecurityConfig
from guard_core.sync._utils.app_scope import app_scope_of
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.handlers import cloud_handler as cloud_module
from guard_core.sync.handlers.cloud_handler import _encode_cached, cloud_handler_for
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore

_AWS = {ipaddress.ip_network("198.51.100.0/24")}
_STORE_FIELD = "cloud_ip_store"
_SHARED_PREFIX = {
    "enable_redis": True,
    "lazy_init": False,
    "block_cloud_providers": set(),
    "redis_url": "redis://127.0.0.1:6538/4",
    "redis_prefix": "wp810:shared:",
}


class _OwnStore:
    """Not an InMemoryCloudIpStore, which the manager takes for no store."""

    def __init__(self) -> None:
        self.held: dict[str, set[str]] = {}

    def get(self, provider: str) -> set[str] | None:
        return self.held.get(provider)

    def set(self, provider: str, ranges: set[str], ttl: int | None = None) -> None:
        self.held[provider] = ranges

    def clear(self) -> None:
        self.held.clear()


def _store_holding_aws() -> _OwnStore:
    store = _OwnStore()
    store.set("AWS", _encode_cached(_AWS, {}), ttl=300)
    return store


def _assign_store(config: SyncSecurityConfig, store: object) -> None:
    """The field is typed for the async tree, so a sync store needs setattr."""
    setattr(config, _STORE_FIELD, store)


def _config(**fields: object) -> SyncSecurityConfig:
    defaults: dict[str, object] = {
        "enable_redis": False,
        "enable_agent": False,
        "block_cloud_providers": {"AWS"},
    }
    return SecurityConfig.model_validate({**defaults, **fields})


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> None:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()


def _after_a_failed_fetch(config: SyncSecurityConfig) -> cloud_module.CloudManager:
    manager = cloud_handler_for(config)
    manager._range_failures = 4
    manager._range_retry_at = time.monotonic() + 300
    return manager


def test_assigned_store_serves_the_next_refresh_without_redis() -> None:
    config = _config(cloud_ip_store=InMemoryCloudIpStore())
    HandlerInitializer(config=config)
    manager = _after_a_failed_fetch(config)
    assert not manager.ranges_retry_due({"AWS"})

    _assign_store(config, _store_holding_aws())

    assert manager.ranges_retry_due({"AWS"})
    manager.refresh({"AWS"})
    assert manager.is_cloud_ip("198.51.100.7", {"AWS"})
    assert not manager.ranges_retry_due({"AWS"})


def test_assigned_store_serves_the_next_refresh_with_redis() -> None:
    config = _config(cloud_ip_store=InMemoryCloudIpStore())
    HandlerInitializer(config=config)
    manager = _after_a_failed_fetch(config)
    manager.redis_handler = MagicMock()

    _assign_store(config, _store_holding_aws())

    assert manager.ranges_retry_due({"AWS"})
    manager.refresh_async({"AWS"})
    assert manager.is_cloud_ip("198.51.100.7", {"AWS"})


def test_assigned_factory_gets_the_serving_apps_redis_handler() -> None:
    config = _config()
    HandlerInitializer(config=config)
    handler = MagicMock()
    app_scope_of(config).redis_handler = handler
    seen: list[object] = []
    store = InMemoryCloudIpStore()

    def factory(redis_handler: object) -> InMemoryCloudIpStore:
        seen.append(redis_handler)
        return store

    _assign_store(config, factory)

    assert seen == [handler]
    assert cloud_handler_for(config)._store is store


def test_assignment_before_an_app_serves_the_config_touches_no_manager() -> None:
    other = _config()
    HandlerInitializer(config=other)
    default = cloud_module.cloud_handler
    before = default._store
    unserved = _config()

    _assign_store(unserved, _store_holding_aws())

    assert default._store is before
    assert cloud_module._APP_CLOUD_MANAGERS.resolve(unserved) is None


def test_assignment_to_none_leaves_the_serving_store() -> None:
    store = InMemoryCloudIpStore()
    config = _config(cloud_ip_store=store)
    HandlerInitializer(config=config)
    cloud_handler_for(config).set_store(store)

    _assign_store(config, None)

    assert cloud_handler_for(config)._store is store


def test_assignment_and_init_agree_for_two_apps_on_the_shared_default() -> None:
    first_store = InMemoryCloudIpStore()
    second_store = InMemoryCloudIpStore()
    first = _config(cloud_ip_store=first_store, **_SHARED_PREFIX)
    initializer = HandlerInitializer(config=first)
    initializer.initialize_redis_handlers()
    second = _config(cloud_ip_store=second_store, **_SHARED_PREFIX)
    HandlerInitializer(config=second).initialize_redis_handlers()
    by_init = cloud_handler_for(first)._store
    assert cloud_handler_for(second) is cloud_handler_for(first)

    third_store = InMemoryCloudIpStore()
    _assign_store(first, third_store)

    assert by_init is second_store
    assert cloud_handler_for(first)._store is third_store
    assert cloud_handler_for(second)._store is third_store


def test_lazy_init_without_redis_still_applies_the_configured_store() -> None:
    store = _store_holding_aws()
    config = _config(cloud_ip_store=store, lazy_init=True)
    HandlerInitializer(config=config).initialize_redis_handlers()

    assert cloud_handler_for(config)._store is store
    cloud_handler_for(config).refresh_async({"AWS"})
    assert cloud_handler_for(config).is_cloud_ip("198.51.100.7", {"AWS"})
