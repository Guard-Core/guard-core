import types
from typing import TYPE_CHECKING, TypeVar

from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync._utils.route_gate import (
    ROUTE_TEMPLATE_STATE_ATTR,
    record_route_template,
)
from guard_core.sync.core.checks.base import SecurityCheck
from guard_core.sync.core.checks.route_prefixes import warn_unmatched_exclude_paths
from guard_core.sync.core.events.event_types import EVENT_ROUTE_UNRESOLVED
from guard_core.sync.handlers.cors_handler import is_preflight
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from guard_core.sync.utils import extract_client_ip, log_activity

if TYPE_CHECKING:
    from guard_core.sync.protocols.middleware_protocol import (
        SyncGuardMiddlewareProtocol,
    )

_Check = TypeVar("_Check", bound="RouteConfigCheck")

UNRESOLVED_ROUTE_REASON = (
    "Route resolution failed; per-route decorator config could not be applied"
)


class RouteConfigCheck(SecurityCheck):
    enforced_on_excluded_paths = True

    def __new__(cls, middleware: "SyncGuardMiddlewareProtocol") -> "RouteConfigCheck":
        steady = (
            _TemplateRecordingRouteConfigCheck
            if cls is RouteConfigCheck
            and callable(getattr(middleware, "route_template", None))
            else cls
        )
        return super().__new__(_born_subclass(steady))

    @property
    def check_name(self) -> str:
        return "route_config"

    def _handle_unresolved_route(
        self, request: SyncGuardRequest
    ) -> GuardResponse | None:
        log_activity(
            request,
            self.logger,
            log_type="suspicious",
            reason=UNRESOLVED_ROUTE_REASON,
            level=self.config.log_suspicious_level,
            passive_mode=self.config.passive_mode,
            check_name=self.check_name,
            muted_check_logs=self.config.muted_check_logs,
            on_block=self.config.on_block,
            sensitive_headers=self.config.log_sensitive_headers,
            sensitive_params=self.config.log_sensitive_params,
            sensitive_body_fields=self.config.log_sensitive_body_fields,
            config=self.config,
        )
        self.middleware.event_bus.send_middleware_event(
            event_type=EVENT_ROUTE_UNRESOLVED,
            request=request,
            action_taken=(
                "request_blocked" if not self.config.passive_mode else "logged_only"
            ),
            reason=UNRESOLVED_ROUTE_REASON,
        )
        if self.config.passive_mode:
            return None
        status = self._unresolved_status(request)
        response: GuardResponse = self.middleware.create_error_response(
            status_code=status, default_message="Route resolution failed"
        )
        if status == 405 and (allow := self._allow_header(request)):
            response.headers["Allow"] = allow
        return response

    def _allow_header(self, request: SyncGuardRequest) -> str:
        allowed_methods = getattr(self.middleware, "allowed_methods", None)
        if not callable(allowed_methods):
            return ""
        try:
            return ", ".join(sorted(set(allowed_methods(str(request.url_path)))))
        except Exception:
            self.logger.error("allowed_methods failed; omitting Allow")
            return ""

    def _unresolved_status(self, request: SyncGuardRequest) -> int:
        if getattr(request.state, "guard_route_id", None):
            return 500
        resolve_route = getattr(self.middleware, "resolve_route", None)
        if callable(resolve_route):
            try:
                if any(True for _ in resolve_route(str(request.url_path))):
                    return 405
            except Exception:
                self.logger.error("resolve_route failed; answering 500")
                return 500
        return 404

    def _is_cors_preflight(self, request: SyncGuardRequest) -> bool:
        return self.config.enable_cors and is_preflight(request.method, request.headers)

    def check(self, request: SyncGuardRequest) -> GuardResponse | None:
        state = request.state
        state.route_config = self.middleware.route_resolver.get_route_config(request)
        state.client_ip = extract_client_ip(
            request, self.config, self.middleware.agent_handler
        )
        if (
            self.config.route_resolution_strict
            and getattr(state, "guard_route_unresolved", False)
            and not self._is_cors_preflight(request)
        ):
            return self._handle_unresolved_route(request)
        return None


def _born_subclass(steady: type[_Check]) -> type[_Check]:
    """A subclass of its own for one instance, whose first `check` warns once and then
    puts the steady `check` on that subclass: no request tests whether it is the first
    and no instance is ever moved to another class."""

    def warn_then_check(
        self: RouteConfigCheck, request: SyncGuardRequest
    ) -> GuardResponse | None:
        warn_unmatched_exclude_paths(self.middleware, self.config)
        type.__setattr__(type(self), "check", steady.check)
        return self.check(request)

    born: type[_Check] = types.new_class(
        steady.__name__,
        (steady,),
        exec_body=lambda ns: ns.update(
            check=warn_then_check,
            __module__=steady.__module__,
            __qualname__=steady.__qualname__,
        ),
    )
    return born


class _TemplateRecordingRouteConfigCheck(RouteConfigCheck):
    def check(self, request: SyncGuardRequest) -> GuardResponse | None:
        state = request.state
        state.route_config = self.middleware.route_resolver.get_route_config(request)
        if getattr(state, ROUTE_TEMPLATE_STATE_ATTR, None) is None:
            record_route_template(request, self.middleware, self.logger)
        state.client_ip = extract_client_ip(
            request, self.config, self.middleware.agent_handler
        )
        if (
            self.config.route_resolution_strict
            and getattr(state, "guard_route_unresolved", False)
            and not self._is_cors_preflight(request)
        ):
            return self._handle_unresolved_route(request)
        return None
