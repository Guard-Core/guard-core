import threading
from typing import TYPE_CHECKING

from guard_core.sync._utils.app_scope import app_scope_of
from guard_core.sync._utils.geo_member_call import settle_geo_member_call
from guard_core.sync.handlers._background_stop import stop_before_redis_closes
from guard_core.sync.handlers._cloud_store_switch import resolve_cloud_ip_store
from guard_core.sync.protocols.cloud_ip_store_protocol import SyncCloudIpStoreProtocol

if TYPE_CHECKING:
    from guard_core.models import SyncSecurityConfig
    from guard_core.sync.decorators.base import BaseSecurityDecorator
    from guard_core.sync.protocols.geo_ip_protocol import SyncGeoIPHandler
    from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol


class CloudInitializationMixin:
    config: "SyncSecurityConfig"
    redis_handler: "SyncRedisHandlerProtocol | None" = None
    geo_ip_handler: "SyncGeoIPHandler | None" = None
    guard_decorator: "BaseSecurityDecorator | None" = None
    _lazy_init_task: "threading.Thread | None" = None

    def _run_lazy_init(self) -> None: ...

    def _stop_lazy_init(self) -> None: ...

    def _cloud_providers_to_load(self) -> frozenset[str]:
        providers = set(self.config.block_cloud_providers or ())
        route_configs = getattr(self.guard_decorator, "_route_configs", {})
        for route_config in route_configs.values():
            providers.update(route_config.block_cloud_providers)
        return frozenset(providers)

    def _resolve_cloud_ip_store(self) -> SyncCloudIpStoreProtocol:
        return resolve_cloud_ip_store(self.config.cloud_ip_store, self.redis_handler)

    def _apply_configured_cloud_ip_store(self) -> None:
        from guard_core.sync.handlers.cloud_handler import cloud_handler_for

        if self.config.cloud_ip_store is not None:
            cloud_handler_for(self.config).set_store(self._resolve_cloud_ip_store())
        app_scope_of(self.config).cloud_store_applied = True

    def _load_cloud_and_geo_without_redis(self) -> None:
        from guard_core.sync.handlers.cloud_handler import cloud_handler_for

        self._apply_configured_cloud_ip_store()
        if providers := self._cloud_providers_to_load():
            cloud_handler_for(self.config).refresh(providers)
        if self.geo_ip_handler is not None:
            settle_geo_member_call(self.geo_ip_handler, "initialize")

    def _initialize_cloud_and_geo_redis(
        self, redis_handler: "SyncRedisHandlerProtocol"
    ) -> None:
        from guard_core.sync.handlers.cloud_handler import cloud_handler_for

        if self.config.lazy_init:
            stop_before_redis_closes(redis_handler, self._stop_lazy_init)
            self._lazy_init_task = threading.Thread(
                target=self._run_lazy_init, daemon=True
            )
            self._lazy_init_task.start()
            return
        if providers := self._cloud_providers_to_load():
            cloud_handler_for(self.config).initialize_redis(
                redis_handler,
                providers,
                ttl=self.config.cloud_ip_refresh_interval,
            )
        if self.geo_ip_handler is not None:
            settle_geo_member_call(
                self.geo_ip_handler, "initialize_redis", redis_handler
            )
