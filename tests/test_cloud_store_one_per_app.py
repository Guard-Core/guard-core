import gc
import weakref
from collections.abc import Iterator
from ipaddress import ip_network
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

import pytest

from guard_core._utils.app_managers import release_app
from guard_core.core.checks.implementations.cloud_ip_refresh import CloudIpRefreshCheck
from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers.cloud_handler import _encode_cached, cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore, RedisCloudIpStore
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore
from tests.conftest import suite_redis_prefix

_NETWORK = ip_network("198.51.100.0/24")
_PREFIX = "wp818:one-per-app:"
_OTHER_PREFIX = "wp818:other-prefix:"


class _OwnStore:
    def __init__(self) -> None:
        self.held: dict[str, set[str]] = {}
        self.reads = 0

    async def get(self, provider: str) -> set[str] | None:
        self.reads += 1
        return self.held.get(provider)

    async def set(
        self, provider: str, ranges: set[str], ttl: int | None = None
    ) -> None:
        self.held[provider] = ranges

    async def clear(self) -> None:
        self.held.clear()


async def _store_holding_aws() -> _OwnStore:
    store = _OwnStore()
    await store.set("AWS", _encode_cached({_NETWORK}, {}), ttl=300)
    return store


def _config(prefix: str = _PREFIX, **fields: object) -> SecurityConfig:
    defaults: dict[str, object] = {
        "enable_redis": True,
        "enable_agent": False,
        "lazy_init": False,
        "block_cloud_providers": set(),
        "redis_url": "redis://127.0.0.1:6538/4",
        "redis_prefix": prefix,
    }
    return SecurityConfig.model_validate({**defaults, **fields})


async def _start(config: SecurityConfig) -> HandlerInitializer:
    initializer = HandlerInitializer(config=config)
    await initializer.initialize_redis_handlers()
    return initializer


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> Iterator[None]:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False
    yield
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False


async def test_a_second_app_with_its_own_store_is_not_served_by_the_default() -> None:
    first_store, second_store = _OwnStore(), _OwnStore()
    first = _config(cloud_ip_store=first_store)
    second = _config(cloud_ip_store=second_store)
    await _start(first)
    await _start(second)

    default = cloud_handler_for(first)
    assert default is cloud_module.cloud_handler
    assert default._store is first_store
    assert cloud_handler_for(second) is not default
    assert cloud_handler_for(second)._store is second_store


async def test_two_stores_built_per_app_are_two_values_and_two_managers() -> None:
    first = _config(cloud_ip_store=OfflineCloudIpStore())
    second = _config(cloud_ip_store=OfflineCloudIpStore())
    await _start(first)
    await _start(second)

    assert cloud_handler_for(second) is not cloud_handler_for(first)


@pytest.mark.parametrize("shape", ["instance", "factory", "none"])
async def test_apps_with_the_same_configured_value_keep_sharing_the_default(
    shape: str,
) -> None:
    shared: object = {
        "instance": _OwnStore(),
        "factory": lambda redis_handler: _OwnStore(),
        "none": None,
    }[shape]
    first = _config(cloud_ip_store=shared)
    second = _config(cloud_ip_store=shared)
    await _start(first)
    await _start(second)

    assert cloud_handler_for(second) is cloud_handler_for(first)


async def test_an_app_with_a_store_beside_apps_without_one_has_its_own_manager() -> (
    None
):
    first = _config()
    second = _config(cloud_ip_store=_OwnStore())
    await _start(first)
    await _start(second)

    assert cloud_handler_for(second) is not cloud_handler_for(first)
    assert cloud_handler_for(first)._store is not second.cloud_ip_store


async def _two_apps_on_the_default() -> tuple[SecurityConfig, SecurityConfig]:
    first, second = _config(), _config()
    await _start(first)
    await _start(second)
    assert cloud_handler_for(second) is cloud_handler_for(first)
    return first, second


async def test_a_store_assigned_to_one_of_two_apps_serves_that_app_only() -> None:
    first, second = await _two_apps_on_the_default()
    default = cloud_handler_for(first)
    before = default._store
    store = await _store_holding_aws()

    second.cloud_ip_store = store

    assert cloud_handler_for(first) is default
    assert default._store is before
    assert cloud_handler_for(second) is not default
    assert cloud_handler_for(second)._store is store


async def test_a_check_built_before_the_assignment_follows_the_app() -> None:
    first, second = await _two_apps_on_the_default()
    middleware = Mock()
    middleware.config = second
    middleware.route_resolver.get_cloud_providers_to_check.return_value = set()
    refresh_check = CloudIpRefreshCheck(middleware)
    provider_check = CloudProviderCheck(middleware)
    store = await _store_holding_aws()
    before = refresh_check.cloud_handler
    assert before is cloud_handler_for(first)

    second.cloud_ip_store = store
    request = SimpleNamespace(state=SimpleNamespace(is_whitelisted=True))
    await refresh_check.check(request)
    await provider_check.check(request)

    assert refresh_check.cloud_handler is cloud_handler_for(second)
    assert provider_check.cloud_handler is cloud_handler_for(second)
    assert refresh_check.cloud_handler is not before
    await refresh_check.cloud_handler.refresh_async({"AWS"})
    assert store.reads == 1
    assert provider_check.cloud_handler.is_cloud_ip("198.51.100.7", {"AWS"})


async def test_a_check_with_a_handler_assigned_on_it_keeps_that_handler() -> None:
    config = _config()
    await _start(config)
    middleware = Mock()
    middleware.config = config
    check = CloudProviderCheck(middleware)
    handler = MagicMock()

    check.cloud_handler = handler

    assert check.cloud_handler is handler


async def test_assigning_none_moves_the_app_back_to_the_default() -> None:
    first, second = await _two_apps_on_the_default()
    default = cloud_handler_for(first)
    second.cloud_ip_store = await _store_holding_aws()
    assert cloud_handler_for(second) is not default

    second.cloud_ip_store = None

    assert cloud_handler_for(second) is default
    assert not isinstance(default._store, _OwnStore)


async def test_a_store_assigned_before_init_gives_the_app_its_own_manager() -> None:
    first, second = _config(), _config()
    await _start(first)
    initializer = HandlerInitializer(config=second)
    default = cloud_handler_for(first)
    assert cloud_handler_for(second) is default
    store = await _store_holding_aws()

    second.cloud_ip_store = store
    await initializer.initialize_redis_handlers()

    assert cloud_handler_for(first) is default
    assert not isinstance(default._store, _OwnStore)
    assert cloud_handler_for(second) is not default
    assert cloud_handler_for(second)._store is store


async def test_the_app_alone_on_the_default_takes_a_new_store_there() -> None:
    config = _config()
    await _start(config)
    store = await _store_holding_aws()

    config.cloud_ip_store = store

    assert cloud_handler_for(config) is cloud_module.cloud_handler
    assert cloud_module.cloud_handler._store is store


async def test_the_serving_app_assigning_a_store_hands_the_default_on() -> None:
    first, second = await _two_apps_on_the_default()
    default = cloud_handler_for(first)

    first.cloud_ip_store = await _store_holding_aws()

    assert cloud_handler_for(first) is not default
    assert cloud_handler_for(second) is default
    assert cloud_module._APP_CLOUD_MANAGERS.uses_default(second)
    assert not isinstance(default._store, _OwnStore)


async def _started_and_collected_first_app() -> tuple[SecurityConfig, str]:
    first, second = _config(), _config()
    await _start(first)
    await _start(second)
    assert cloud_module._APP_CLOUD_MANAGERS.uses_default(second)
    ref = weakref.ref(first)
    del first
    gc.collect()
    assert ref() is None
    return second, _PREFIX


@pytest.mark.parametrize("third", ["same_prefix", "other_prefix", "no_redis"])
async def test_a_takeover_with_a_sharer_left_hands_serving_to_the_sharer(
    third: str,
) -> None:
    second, _ = await _started_and_collected_first_app()
    default = cloud_module.cloud_handler
    default.redis_handler = None
    marker = _OwnStore()
    default.set_store(marker)

    config = {
        "same_prefix": lambda: _config(),
        "other_prefix": lambda: _config(_OTHER_PREFIX),
        "no_redis": lambda: _config(enable_redis=False),
    }[third]()
    HandlerInitializer(config=config)

    managers = cloud_module._APP_CLOUD_MANAGERS
    assert managers.uses_default(second)
    assert default._store is marker
    assert managers.uses_default(config) is (third == "same_prefix")
    assert (cloud_handler_for(config) is default) is (third == "same_prefix")
    release_app(second)
    release_app(config)


async def test_an_app_on_its_own_manager_keeps_it_when_another_store_is_assigned() -> (
    None
):
    first = _config(cloud_ip_store=_OwnStore())
    second = _config(cloud_ip_store=_OwnStore())
    await _start(first)
    await _start(second)
    own = cloud_handler_for(second)
    assert own is not cloud_handler_for(first)
    replacement = await _store_holding_aws()

    second.cloud_ip_store = replacement

    assert cloud_handler_for(second) is own
    assert own._store is replacement


def _request_that_needs_no_ranges() -> SimpleNamespace:
    return SimpleNamespace(state=SimpleNamespace(is_whitelisted=True))


async def test_a_check_looks_up_its_manager_again_only_when_its_own_app_moved() -> None:
    first, second = await _two_apps_on_the_default()
    middleware = Mock()
    middleware.config = first
    middleware.route_resolver.get_cloud_providers_to_check.return_value = set()
    check = CloudProviderCheck(middleware)
    request = _request_that_needs_no_ranges()

    second.cloud_ip_store = await _store_holding_aws()
    with patch.object(
        cloud_module, "cloud_handler_for", wraps=cloud_module.cloud_handler_for
    ) as lookup:
        await check.check(request)
        assert lookup.call_count == 0

        first.cloud_ip_store = await _store_holding_aws()
        await check.check(request)
        assert lookup.call_count == 2  # once to take the manager, once to confirm


async def test_a_handler_assigned_on_a_check_survives_every_move() -> None:
    first, second = await _two_apps_on_the_default()
    middleware = Mock()
    middleware.config = first
    check = CloudProviderCheck(middleware)
    handler = MagicMock()
    check.cloud_handler = handler
    request = _request_that_needs_no_ranges()

    second.cloud_ip_store = await _store_holding_aws()
    await check.check(request)
    first.cloud_ip_store = await _store_holding_aws()
    await check.check(request)

    assert check.cloud_handler is handler


async def test_a_store_of_its_own_gets_ranges_of_its_own() -> None:
    first, second = await _two_apps_on_the_default()
    default = cloud_handler_for(first)

    second.cloud_ip_store = await _store_holding_aws()
    own = cloud_handler_for(second)
    await own.refresh_async({"AWS"})

    assert own.is_cloud_ip("198.51.100.7", {"AWS"})
    assert not default.is_cloud_ip("198.51.100.7", {"AWS"})
    assert own.ip_ranges is not default.ip_ranges


async def test_none_switches_to_the_redis_backed_store_with_a_redis_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def fetch(provider: str) -> tuple[set[object], dict[str, str]]:
        return {_NETWORK}, {}

    monkeypatch.setattr(cloud_module, "_fetch_provider_ranges", fetch)
    config = _config(
        suite_redis_prefix("wp818-none"),
        cloud_ip_store=_OwnStore(),
        block_cloud_providers={"AWS"},
    )
    redis = RedisManager(config)
    await HandlerInitializer(
        config=config, redis_handler=redis
    ).initialize_redis_handlers()
    manager = cloud_handler_for(config)
    assert isinstance(manager._store, _OwnStore)

    config.cloud_ip_store = None

    assert isinstance(manager._store, RedisCloudIpStore)
    assert manager._store._redis is redis
    assert manager._redis_store_is_the_engines is True
    await manager.refresh_async({"AWS"})
    assert await redis.get_key("cloud_ip_v2", "AWS") is not None
    await redis.delete("cloud_ip_v2", "AWS")
    await redis.close()
