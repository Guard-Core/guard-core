from collections.abc import Collection
from typing import ClassVar

from guard_core._utils.agent_events import agent_receives_events
from guard_core._utils.detection_scan import _user_agent_verdict
from guard_core._utils.log_privacy import log_header_value
from guard_core._utils.request_logging import redact_header_value_for_display
from guard_core._utils.rule_attribution import user_agent_attribution
from guard_core._utils.rule_attribution_shared import Stamp
from guard_core._utils.user_agent_syntax import KIND_OVER_LENGTH
from guard_core.core.checks._pending_ban import resolve_pending_ban
from guard_core.core.checks.base import SecurityCheck
from guard_core.core.checks.helpers import (
    check_user_agent_allowed,
    emit_decorator_event,
    report_hostile_signal,
    route_config_applies,
)
from guard_core.core.events.event_types import (
    EVENT_DECORATOR_VIOLATION,
    EVENT_USER_AGENT_BLOCKED,
)
from guard_core.decorators.base import RouteConfig
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import GuardRequest
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.utils import log_activity


class UserAgentCheck(SecurityCheck):
    defers_ban_read = True
    leaves_ban_pending = True
    container_fields: ClassVar[tuple[str, ...]] = ("blocked_user_agents",)

    @property
    def check_name(self) -> str:
        return "user_agent"

    @classmethod
    def applies_to(
        cls,
        config: SecurityConfig,
        route_configs: Collection[RouteConfig] | None,
    ) -> bool:
        return (
            bool(config.blocked_user_agents)
            or config.block_empty_user_agent
            or route_config_applies(
                route_configs, lambda rc: bool(rc.blocked_user_agents)
            )
            or config.enable_dynamic_rules
        )

    async def check(self, request: GuardRequest) -> GuardResponse | None:
        if (
            getattr(request.state, "is_whitelisted", False)
            or getattr(request.state, "is_exempt", False) is True
        ):
            return None

        route_config = getattr(request.state, "route_config", None)
        user_agent = request.headers.get("User-Agent", "")
        empty_user_agent = self.config.block_empty_user_agent and not user_agent.strip()

        if not empty_user_agent and await check_user_agent_allowed(
            user_agent, route_config, self.config
        ):
            return None
        return await self._deny(request, route_config, user_agent, empty_user_agent)

    async def _rule_attribution(self, user_agent: str, empty_user_agent: bool) -> Stamp:
        if empty_user_agent or not agent_receives_events(
            self.middleware.event_bus, self.config
        ):
            return {}
        return await user_agent_attribution(
            self.config, user_agent, self.config.blocked_user_agents
        )

    async def _over_length_octets(
        self, route_config: RouteConfig | None, user_agent: str
    ) -> int | None:
        scopes = [self.config.blocked_user_agents]
        if route_config and route_config.blocked_user_agents:
            scopes.insert(0, route_config.blocked_user_agents)
        for patterns in scopes:
            verdict = _user_agent_verdict(user_agent, patterns)
            if verdict is not None and verdict.over_length is not None:
                return verdict.over_length
        return None

    async def _displayed_user_agent(
        self,
        route_config: RouteConfig | None,
        user_agent: str,
        empty_user_agent: bool,
    ) -> tuple[str, dict[str, object]]:
        if empty_user_agent:
            return "(empty)", {}
        octets = await self._over_length_octets(route_config, user_agent)
        if octets is not None:
            return f"(over_length, {octets} octets)", {
                "violation_kind": KIND_OVER_LENGTH,
                "user_agent_octets": octets,
            }
        return redact_header_value_for_display(
            user_agent,
            self.config.log_sensitive_params,
            self.config.log_sensitive_body_fields,
            self.config.log_sensitive_headers,
        ), {}

    async def _deny(
        self,
        request: GuardRequest,
        route_config: RouteConfig | None,
        user_agent: str,
        empty_user_agent: bool,
    ) -> GuardResponse | None:
        banned = await resolve_pending_ban(request, "user_agent")
        if banned is not None:
            return banned
        redacted_user_agent, kind_metadata = await self._displayed_user_agent(
            route_config, user_agent, empty_user_agent
        )
        logged_reason = (
            f"Blocked user agent: {log_header_value(redacted_user_agent, self.config)}"
        )
        await log_activity(
            request,
            self.logger,
            log_type="suspicious",
            reason=f"Blocked user agent: {redacted_user_agent}",
            log_reason=logged_reason,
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

        if route_config and route_config.blocked_user_agents:
            await emit_decorator_event(
                self.middleware,
                request,
                event_type=EVENT_DECORATOR_VIOLATION,
                action_taken="request_blocked"
                if not self.config.passive_mode
                else "logged_only",
                reason=f"User agent '{redacted_user_agent}' blocked",
                decorator_type="access_control",
                violation_type="user_agent",
                blocked_user_agent=redacted_user_agent,
                **kind_metadata,
            )
        else:
            await self.middleware.event_bus.send_middleware_event(
                event_type=EVENT_USER_AGENT_BLOCKED,
                request=request,
                action_taken="request_blocked"
                if not self.config.passive_mode
                else "logged_only",
                reason=f"User agent '{redacted_user_agent}' in global blocklist",
                user_agent=redacted_user_agent,
                filter_type="global",
                **kind_metadata,
                **await self._rule_attribution(user_agent, empty_user_agent),
            )

        if self.config.passive_mode:
            return None
        await report_hostile_signal(
            self,
            request,
            "user_agent",
            f"Blocked user agent: {redacted_user_agent}",
            "user_agent",
            log_trigger_info=logged_reason,
        )
        return await self.middleware.create_error_response(
            status_code=403,
            default_message="User-Agent not allowed",
        )
