import sys
from collections.abc import Callable
from typing import TYPE_CHECKING, TypeGuard

from guard_core._security_config_cloud_store_validators import (
    _CLOUD_IP_STORE_MEMBERS,
)
from guard_core.sync._utils.app_scope import existing_app_scope_of
from guard_core.sync._utils.capability import has_callables
from guard_core.sync.protocols.cloud_ip_store_protocol import SyncCloudIpStoreProtocol
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol

if TYPE_CHECKING:
    from guard_core.models import SyncSecurityConfig


def _is_cloud_ip_store_factory(
    store: object,
) -> TypeGuard[Callable[[SyncRedisHandlerProtocol | None], SyncCloudIpStoreProtocol]]:
    return isinstance(store, type) or (
        callable(store) and not has_callables(store, _CLOUD_IP_STORE_MEMBERS)
    )


def _is_cloud_ip_store(store: object) -> TypeGuard[SyncCloudIpStoreProtocol]:
    return store is not None and not _is_cloud_ip_store_factory(store)


def resolve_cloud_ip_store(
    store: object, redis_handler: SyncRedisHandlerProtocol | None
) -> SyncCloudIpStoreProtocol:
    if _is_cloud_ip_store_factory(store):
        return store(redis_handler)
    if _is_cloud_ip_store(store):
        return store
    raise TypeError("cloud_ip_store is neither a store nor a store factory")


def prepare_switch_to_assigned_cloud_ip_store(
    config: "SyncSecurityConfig", store: object
) -> Callable[[], None] | None:
    """What to do once ``store`` is assigned to the field, or ``None`` when no
    manager serves this config. The store is resolved here, before the field
    changes, so a factory that raises leaves the field and the serving store as
    they were. An app that is not initialized yet has no Redis handler: it only
    moves to the manager its value calls for, and its initialization resolves the
    store. ``None`` is the auto-constructed store, Redis-backed with Redis.
    The module default is never touched for another app."""
    cloud_handler = sys.modules.get(f"{__package__}.cloud_handler")
    if (
        cloud_handler is None
        or cloud_handler._APP_CLOUD_MANAGERS.resolve(config) is None
    ):
        return None
    scope = existing_app_scope_of(config)
    if scope is None or not scope.cloud_store_applied:
        return lambda: cloud_handler.rebind_cloud_handler(config)
    redis_handler = scope.redis_handler
    resolved = (
        _auto_constructed_cloud_ip_store(redis_handler)
        if store is None
        else resolve_cloud_ip_store(store, redis_handler)
    )
    engines = store is None and redis_handler is not None
    return lambda: cloud_handler.rebind_cloud_handler(config, resolved, engines)


def switch_to_assigned_cloud_ip_store(
    config: "SyncSecurityConfig",
    store: object,
    prepared: Callable[[], None] | None = None,
) -> None:
    """Hand a cloud_ip_store assigned to the manager serving this config.
    ``prepared`` is what ``prepare_switch_to_assigned_cloud_ip_store`` returned
    for the same assignment; without it the store is resolved here."""
    if prepared is None:
        prepared = prepare_switch_to_assigned_cloud_ip_store(config, store)
    if prepared is not None:
        prepared()


def _auto_constructed_cloud_ip_store(
    redis_handler: SyncRedisHandlerProtocol | None,
) -> SyncCloudIpStoreProtocol:
    from guard_core.sync.handlers.cloud_ip_stores import (
        InMemoryCloudIpStore,
        RedisCloudIpStore,
    )

    if redis_handler is None:
        return InMemoryCloudIpStore()
    return RedisCloudIpStore(redis_handler)
