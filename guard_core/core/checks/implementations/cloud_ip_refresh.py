import time
from collections.abc import Collection
from typing import TYPE_CHECKING, ClassVar

from guard_core.core.checks.base import SecurityCheck
from guard_core.core.checks.helpers import route_config_applies
from guard_core.decorators.base import RouteConfig
from guard_core.models import SecurityConfig, cloud_blocking_enabled
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse

if TYPE_CHECKING:
    from guard_core.protocols.middleware_protocol import GuardMiddlewareProtocol


class CloudIpRefreshCheck(SecurityCheck):
    requires: ClassVar[tuple[str, ...]] = ("cloud",)
    container_fields: ClassVar[tuple[str, ...]] = ("block_cloud_providers",)

    def __init__(self, middleware: "GuardMiddlewareProtocol") -> None:
        super().__init__(middleware)
        self._follow_the_cloud_manager()

    def _follow_its_app_to_another_cloud_manager(self) -> None:
        # A handler assigned on the check by hand is never replaced.
        if self.cloud_handler is self._followed:
            self._follow_the_cloud_manager()
        else:
            self._cloud_moves = self._moves.count

    def _follow_the_cloud_manager(self) -> None:
        # An assigned cloud_ip_store can move the app onto another manager.
        from guard_core.handlers.cloud_handler import cloud_handler_for, cloud_moves_of

        self.cloud_handler = self._followed = cloud_handler_for(self.config)
        self._moves = cloud_moves_of(self.config)
        self._cloud_moves = self._moves.count

    @property
    def check_name(self) -> str:
        return "cloud_ip_refresh"

    @classmethod
    def applies_to(
        cls,
        config: SecurityConfig,
        route_configs: Collection[RouteConfig] | None,
    ) -> bool:
        return cloud_blocking_enabled(config) or route_config_applies(
            route_configs, lambda rc: bool(rc.block_cloud_providers)
        )

    async def check(self, request: GuardRequest) -> GuardResponse | None:
        if self._cloud_moves != self._moves.count:
            self._follow_its_app_to_another_cloud_manager()
        route_config = getattr(request.state, "route_config", None)
        cloud_providers_to_check = (
            self.middleware.route_resolver.get_cloud_providers_to_check(route_config)
        )
        if not cloud_providers_to_check:
            return None

        if self.cloud_handler.store_switched:
            await self.cloud_handler.adopt_the_switched_store(cloud_providers_to_check)

        if (
            time.time() - self.middleware.last_cloud_ip_refresh
            > self.config.cloud_ip_refresh_interval
            or self.cloud_handler.ranges_retry_due(cloud_providers_to_check)
        ):
            previous_refresh = self.middleware.last_cloud_ip_refresh
            self.middleware.last_cloud_ip_refresh = int(time.time())
            providers = set(cloud_providers_to_check)
            adapter_covers_providers = providers <= set(
                self.config.block_cloud_providers or ()
            )
            from guard_core.handlers.cloud_handler import cloud_handler

            # An adapter's refresh runs on the module-level manager, so an app with
            # a manager of its own (another prefix) refreshes through that manager.
            adapter_refreshes = (
                adapter_covers_providers and self.cloud_handler is cloud_handler
            )
            scheduled = await self.cloud_handler.schedule_refresh(
                providers,
                ttl=self.config.cloud_ip_refresh_interval,
                refresh=self.middleware.refresh_cloud_ip_ranges
                if adapter_refreshes
                else None,
            )
            if not scheduled:
                self.middleware.last_cloud_ip_refresh = previous_refresh
        return None
