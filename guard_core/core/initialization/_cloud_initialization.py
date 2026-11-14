import asyncio
from typing import TYPE_CHECKING

from guard_core._utils.app_scope import app_scope_of
from guard_core._utils.geo_member_call import settle_geo_member_call
from guard_core.handlers._background_stop import stop_before_redis_closes
from guard_core.handlers._cloud_store_switch import resolve_cloud_ip_store
from guard_core.protocols.cloud_ip_store_protocol import CloudIpStoreProtocol

if TYPE_CHECKING:
    from guard_core._geo_handler_for_tree import GeoIPHandlerOfThisTree
    from guard_core.decorators.base import BaseSecurityDecorator
    from guard_core.models import SecurityConfig
    from guard_core.protocols.redis_protocol import RedisHandlerProtocol


class CloudInitializationMixin:
    config: "SecurityConfig"
    redis_handler: "RedisHandlerProtocol | None" = None
    geo_ip_handler: "GeoIPHandlerOfThisTree | None" = None
    guard_decorator: "BaseSecurityDecorator | None" = None
    _lazy_init_task: "asyncio.Task[None] | None" = None

    async def _run_lazy_init(self) -> None: ...

    async def _stop_lazy_init(self) -> None: ...

    def _cloud_providers_to_load(self) -> frozenset[str]:
        providers = set(self.config.block_cloud_providers or ())
        route_configs = getattr(self.guard_decorator, "_route_configs", {})
        for route_config in route_configs.values():
            providers.update(route_config.block_cloud_providers)
        return frozenset(providers)

    def _resolve_cloud_ip_store(self) -> CloudIpStoreProtocol:
        return resolve_cloud_ip_store(self.config.cloud_ip_store, self.redis_handler)

    def _apply_configured_cloud_ip_store(self) -> None:
        from guard_core.handlers.cloud_handler import cloud_handler_for

        if self.config.cloud_ip_store is not None:
            cloud_handler_for(self.config).set_store(self._resolve_cloud_ip_store())
        app_scope_of(self.config).cloud_store_applied = True

    async def _load_cloud_and_geo_without_redis(self) -> None:
        from guard_core.handlers.cloud_handler import cloud_handler_for

        self._apply_configured_cloud_ip_store()
        if providers := self._cloud_providers_to_load():
            await cloud_handler_for(self.config).refresh(providers)
        if self.geo_ip_handler is not None:
            await settle_geo_member_call(self.geo_ip_handler, "initialize")

    async def _initialize_cloud_and_geo_redis(
        self, redis_handler: "RedisHandlerProtocol"
    ) -> None:
        from guard_core.handlers.cloud_handler import cloud_handler_for

        if self.config.lazy_init:
            stop_before_redis_closes(redis_handler, self._stop_lazy_init)
            self._lazy_init_task = asyncio.create_task(self._run_lazy_init())
            return
        if providers := self._cloud_providers_to_load():
            await cloud_handler_for(self.config).initialize_redis(
                redis_handler,
                providers,
                ttl=self.config.cloud_ip_refresh_interval,
            )
        if self.geo_ip_handler is not None:
            await settle_geo_member_call(
                self.geo_ip_handler, "initialize_redis", redis_handler
            )
