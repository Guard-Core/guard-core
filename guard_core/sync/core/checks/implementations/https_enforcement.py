from collections.abc import Collection

from guard_core.models import SyncSecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync._utils.forwarded_proto import request_is_https
from guard_core.sync._utils.ip_extraction import _is_trusted_proxy
from guard_core.sync._utils.nat64 import nat64_table_of
from guard_core.sync.core.checks.base import SecurityCheck
from guard_core.sync.core.checks.helpers import route_config_applies
from guard_core.sync.decorators.base import RouteConfig
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

_NO_FACTORY = "'NoneType' object has no attribute '{}'"


class HttpsEnforcementCheck(SecurityCheck):
    @property
    def check_name(self) -> str:
        return "https_enforcement"

    @classmethod
    def applies_to(
        cls,
        config: SyncSecurityConfig,
        route_configs: Collection[RouteConfig] | None,
    ) -> bool:
        return config.enforce_https or route_config_applies(
            route_configs, lambda rc: rc.require_https
        )

    def _is_request_https(self, request: SyncGuardRequest) -> bool:
        return request_is_https(request, self.config)

    def _is_trusted_proxy(self, connecting_ip: str) -> bool:
        return _is_trusted_proxy(
            connecting_ip,
            self.config.trusted_proxies,
            nat64_table_of(self.config),
            self.config,
        )

    def _create_https_redirect(self, request: SyncGuardRequest) -> GuardResponse:
        response_factory = self.middleware.response_factory
        if response_factory is None:
            raise AttributeError(_NO_FACTORY.format("create_https_redirect"))
        result: GuardResponse = response_factory.create_https_redirect(request)
        return result

    def check(self, request: SyncGuardRequest) -> GuardResponse | None:
        route_config = getattr(request.state, "route_config", None)

        https_required = self.config.enforce_https or bool(
            route_config and route_config.require_https
        )
        if not https_required:
            return None

        if self._is_request_https(request):
            return None

        self.middleware.event_bus.send_https_violation_event(request, route_config)

        if not self.config.passive_mode:
            return self._create_https_redirect(request)

        return None
