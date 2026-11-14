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


def switch_to_assigned_cloud_ip_store(
    config: "SyncSecurityConfig", store: object
) -> None:
    """Hand a cloud_ip_store assigned after initialization to the manager serving
    this config. An app that is not initialized yet has none: its initialization
    applies the store. The module default is never touched for another app."""
    cloud_handler = sys.modules.get(f"{__package__}.cloud_handler")
    if cloud_handler is None or store is None:
        return
    manager = cloud_handler._APP_CLOUD_MANAGERS.resolve(config)
    if manager is None:
        return
    scope = existing_app_scope_of(config)
    redis_handler = None if scope is None else scope.redis_handler
    manager.switch_store_of_the_serving_app(
        resolve_cloud_ip_store(store, redis_handler)
    )
