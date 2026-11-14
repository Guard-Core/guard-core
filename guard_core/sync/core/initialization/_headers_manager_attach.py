from typing import cast

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.app_scope import existing_app_scope_of
from guard_core.sync._utils.config_registry import REDIS_HANDLERS
from guard_core.sync.handlers.redis_handler import (
    RedisManager,
    is_connected_redis_manager,
)
from guard_core.sync.handlers.security_headers_handler import security_headers_manager
from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol


def _no_longer_usable(handler: object) -> bool:
    return isinstance(handler, RedisManager) and not is_connected_redis_manager(handler)


def attach_security_headers_manager_to_redis(
    redis_handler: SyncRedisHandlerProtocol | None, config: SyncSecurityConfig
) -> None:
    # Only a connected, real handler: the manager reads and writes through it, and
    # an unconnected one would only retry its own connection on every operation. A
    # handler the manager kept from an app that closed it is replaced.
    if (
        redis_handler is not None
        and (
            security_headers_manager.redis_handler is None
            or _no_longer_usable(security_headers_manager.redis_handler)
        )
        and is_connected_redis_manager(redis_handler)
    ):
        security_headers_manager.initialize_redis(redis_handler, config)


def _redis_handler_of_the_app(config: object) -> object | None:
    try:
        scope = existing_app_scope_of(cast("SyncSecurityConfig", config))
    except AttributeError:
        return None
    return None if scope is None else scope.redis_handler


def release_security_headers_redis_of(config: object, other_apps: list[object]) -> None:
    """The headers manager is shared by every app: when the app that gave it its
    Redis handler is released, it serves the handler of another running app, or
    none, never the handler of an app that is gone."""
    from guard_core.sync.handlers import security_headers_handler

    manager = security_headers_handler.security_headers_manager
    gone = (REDIS_HANDLERS.lookup(config), _redis_handler_of_the_app(config))
    if manager.redis_handler is None or not any(
        manager.redis_handler is handler for handler in gone
    ):
        return
    manager.redis_handler = None
    for other in other_apps:
        survivor = _redis_handler_of_the_app(other)
        if is_connected_redis_manager(survivor):
            manager.redis_handler = survivor
            return
