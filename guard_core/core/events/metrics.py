import logging
from datetime import datetime, timezone

from guard_core._utils.request_logging import redact_endpoint_for_display
from guard_core._utils.route_gate import metric_route_template
from guard_core._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.core.events.event_types import (
    METRIC_ERROR_RATE,
    METRIC_REQUEST_COUNT,
    METRIC_RESPONSE_TIME,
    EventFilter,
)
from guard_core.models import SecurityConfig
from guard_core.protocols.agent_protocol import AgentHandlerProtocol
from guard_core.protocols.request_protocol import GuardRequest

MAX_UNMATCHED_METRIC_ENDPOINTS = 1000
OTHER_METRIC_ENDPOINT = "other"


class MetricsCollector:
    def __init__(
        self,
        agent_handler: AgentHandlerProtocol | None,
        config: SecurityConfig,
        event_filter: EventFilter | None = None,
    ):
        self.agent_handler = agent_handler
        self.config = config
        self.event_filter = event_filter or EventFilter()
        self.logger = masking_tracebacks(logging.getLogger(__name__))
        self._unmatched_endpoints: set[str] = set()

    def _metric_endpoint(self, request: GuardRequest) -> str:
        """The route template when the request matched a route (bounded by the
        routes), else the redacted path, which a scanner controls: past
        ``MAX_UNMATCHED_METRIC_ENDPOINTS`` distinct ones the rest share one series."""
        template = metric_route_template(request.state)
        if template is not None:
            return template
        endpoint = redact_endpoint_for_display(
            str(request.url_path),
            self.config.log_sensitive_params,
            self.config.log_sensitive_body_fields,
            self.config.log_sensitive_headers,
        )
        if endpoint in self._unmatched_endpoints:
            return endpoint
        if len(self._unmatched_endpoints) >= MAX_UNMATCHED_METRIC_ENDPOINTS:
            return OTHER_METRIC_ENDPOINT
        self._unmatched_endpoints.add(endpoint)
        return endpoint

    async def send_metric(
        self, metric_type: str, value: float, tags: dict[str, str] | None = None
    ) -> None:
        if self.agent_handler and self.config.agent_enable_metrics:
            if not self.event_filter.is_metric_allowed(metric_type):
                return
            try:
                from guard_core._pydantic_plugin_mute import get_telemetry_model

                SecurityMetric = get_telemetry_model("SecurityMetric")

                metric = SecurityMetric(
                    timestamp=datetime.now(timezone.utc),
                    metric_type=metric_type,
                    value=value,
                    tags=tags or {},
                )
                await self.agent_handler.send_metric(metric)
            except Exception as e:
                self.logger.error(
                    f"Failed to send metric to agent: "
                    f"{redacted_exception_text(e, self.config)}"
                )

    async def collect_request_metrics(
        self, request: GuardRequest, response_time: float, status_code: int
    ) -> None:
        if not self.agent_handler or not self.config.agent_enable_metrics:
            return

        endpoint = self._metric_endpoint(request)
        method = request.method

        await self.send_metric(
            METRIC_RESPONSE_TIME,
            response_time,
            {"endpoint": endpoint, "method": method, "status": str(status_code)},
        )

        await self.send_metric(
            METRIC_REQUEST_COUNT, 1.0, {"endpoint": endpoint, "method": method}
        )

        if status_code >= 400:
            await self.send_metric(
                METRIC_ERROR_RATE,
                1.0,
                {"endpoint": endpoint, "method": method, "status": str(status_code)},
            )
