import ipaddress
import time
from unittest.mock import MagicMock, patch

import pytest

from guard_core._utils.app_scope import app_scope_of
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers.cloud_handler import _encode_cached, cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore, RedisCloudIpStore
from guard_core.models import SecurityConfig

_AWS = {ipaddress.ip_network("198.51.100.0/24")}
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

    async def get(self, provider: str) -> set[str] | None:
        return self.held.get(provider)

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        self.held[provider] = ranges

    async def clear(self) -> None:
        self.held.clear()


async def _store_holding_aws() -> _OwnStore:
    store = _OwnStore()
    await store.set("AWS", _encode_cached(_AWS, {}), ttl=300)
    return store


def _config(**fields: object) -> SecurityConfig:
    defaults: dict[str, object] = {
        "enable_redis": False,
        "enable_agent": False,
        "lazy_init": True,
        "block_cloud_providers": {"AWS"},
    }
    return SecurityConfig.model_validate({**defaults, **fields})


async def _initialized(config: SecurityConfig) -> HandlerInitializer:
    initializer = HandlerInitializer(config=config)
    await initializer.initialize_redis_handlers()
    return initializer


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> None:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()


def _after_a_failed_fetch(config: SecurityConfig) -> cloud_module.CloudManager:
    manager = cloud_handler_for(config)
    manager._range_failures = 4
    manager._range_retry_at = time.monotonic() + 300
    return manager


async def test_assigned_store_serves_the_next_refresh_without_redis() -> None:
    config = _config(cloud_ip_store=InMemoryCloudIpStore())
    await _initialized(config)
    manager = _after_a_failed_fetch(config)
    assert not manager.ranges_retry_due({"AWS"})

    config.cloud_ip_store = await _store_holding_aws()

    assert manager.ranges_retry_due({"AWS"})
    await manager.refresh({"AWS"})
    assert manager.is_cloud_ip("198.51.100.7", {"AWS"})
    assert not manager.ranges_retry_due({"AWS"})


async def test_assigned_store_serves_the_next_refresh_with_redis() -> None:
    config = _config(cloud_ip_store=InMemoryCloudIpStore())
    await _initialized(config)
    manager = _after_a_failed_fetch(config)
    manager.redis_handler = MagicMock()

    config.cloud_ip_store = await _store_holding_aws()

    assert manager.ranges_retry_due({"AWS"})
    await manager.refresh_async({"AWS"})
    assert manager.is_cloud_ip("198.51.100.7", {"AWS"})


async def test_assigned_factory_gets_the_serving_apps_redis_handler() -> None:
    config = _config()
    await _initialized(config)
    handler = MagicMock()
    app_scope_of(config).redis_handler = handler
    seen: list[object] = []
    store = InMemoryCloudIpStore()

    def factory(redis_handler: object) -> InMemoryCloudIpStore:
        seen.append(redis_handler)
        return store

    config.cloud_ip_store = factory

    assert seen == [handler]
    assert cloud_handler_for(config)._store is store


async def test_assignment_before_an_app_serves_the_config_touches_no_manager() -> None:
    other = _config()
    HandlerInitializer(config=other)
    default = cloud_module.cloud_handler
    before = default._store
    unserved = _config()

    unserved.cloud_ip_store = await _store_holding_aws()

    assert default._store is before
    assert cloud_module._APP_CLOUD_MANAGERS.resolve(unserved) is None


async def test_assignment_to_none_switches_to_the_in_memory_store_without_redis() -> (
    None
):
    config = _config(cloud_ip_store=await _store_holding_aws())
    await _initialized(config)
    assert not isinstance(cloud_handler_for(config)._store, InMemoryCloudIpStore)

    config.cloud_ip_store = None

    manager = cloud_handler_for(config)
    assert isinstance(manager._store, InMemoryCloudIpStore)
    assert manager._redis_store_is_the_engines is False


async def test_assignment_to_none_switches_to_the_redis_store_with_redis() -> None:
    config = _config(cloud_ip_store=await _store_holding_aws())
    await _initialized(config)
    handler = MagicMock()
    app_scope_of(config).redis_handler = handler

    config.cloud_ip_store = None

    manager = cloud_handler_for(config)
    assert isinstance(manager._store, RedisCloudIpStore)
    assert manager._store._redis is handler
    assert manager._redis_store_is_the_engines is True


async def test_a_raising_factory_leaves_the_field_and_the_serving_store() -> None:
    kept = await _store_holding_aws()
    config = _config(cloud_ip_store=kept)
    await _initialized(config)

    def factory(redis_handler: object) -> InMemoryCloudIpStore:
        raise ConnectionError("store unreachable")

    with pytest.raises(ConnectionError, match="store unreachable"):
        config.cloud_ip_store = factory

    assert config.cloud_ip_store is kept
    assert cloud_handler_for(config)._store is kept


async def test_a_factory_assigned_before_init_waits_for_init_and_never_sees_none() -> (
    None
):
    config = _config()
    initializer = HandlerInitializer(config=config)
    seen: list[object] = []
    store = InMemoryCloudIpStore()

    def factory(redis_handler: object) -> InMemoryCloudIpStore:
        seen.append(redis_handler)
        return store

    config.cloud_ip_store = factory

    assert seen == []
    assert config.cloud_ip_store is factory
    await initializer.initialize_redis_handlers()
    assert seen == [None]
    assert cloud_handler_for(config)._store is store


async def test_the_next_request_reads_the_new_store_once_and_fetches_nothing() -> None:
    config = _config()
    await _initialized(config)
    manager = cloud_handler_for(config)
    reads: list[str] = []
    fetches: list[str] = []

    class _Counting(_OwnStore):
        async def get(self, provider: str) -> set[str] | None:
            reads.append(provider)
            return await super().get(provider)

    async def no_fetch(provider: str) -> tuple[set[object], dict[str, str]]:
        fetches.append(provider)
        return set(), {}

    store = _Counting()
    await store.set("AWS", _encode_cached(_AWS, {}), ttl=300)
    config.cloud_ip_store = store
    with patch.object(cloud_module, "_fetch_provider_ranges", no_fetch):
        await manager.refresh({"AWS"})

    assert reads == ["AWS"]
    assert fetches == []
    assert manager.is_cloud_ip("198.51.100.7", {"AWS"})


async def test_lazy_init_without_redis_still_applies_the_configured_store() -> None:
    store = await _store_holding_aws()
    config = _config(cloud_ip_store=store, lazy_init=True)
    await HandlerInitializer(config=config).initialize_redis_handlers()

    assert cloud_handler_for(config)._store is store
    await cloud_handler_for(config).refresh_async({"AWS"})
    assert cloud_handler_for(config).is_cloud_ip("198.51.100.7", {"AWS"})
