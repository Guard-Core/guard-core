"""A process-global telemetry resource (the OpenTelemetry providers, the logfire
configuration) is released only by the last handler that uses it, so the first warm
state to stop does not cut the telemetry of the others (LEDGER 6.1375).

Each pin runs in its own interpreter: the global providers are set once per process."""

import subprocess
import sys
import textwrap

from tests.bounded_threads import BARRIER_TIMEOUT_S

_OTEL_PREAMBLE = textwrap.dedent(
    """
    import asyncio
    import io
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from opentelemetry import metrics, trace
    from opentelemetry.sdk.metrics.export import ConsoleMetricExporter
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    exporters = []

    def fake_span_exporter(**_kwargs):
        exporter = InMemorySpanExporter()
        exporters.append(exporter)
        return exporter

    def fake_metric_exporter(**_kwargs):
        return ConsoleMetricExporter(out=io.StringIO())

    for _p in (
        patch(
            "guard_core.core.events.otel_handler.OTLPSpanExporter",
            fake_span_exporter,
        ),
        patch(
            "guard_core.core.events.otel_handler.OTLPMetricExporter",
            fake_metric_exporter,
        ),
    ):
        _p.start()

    from guard_core.core.events.otel_handler import OtelHandler

    class Config:
        otel_service_name = "guard-core-test"
        otel_exporter_endpoint = "http://localhost:4318"
        otel_resource_attributes: dict = {}

    EVENT = SimpleNamespace(event_type="late", metadata={})
    """
)

_LOGFIRE_PREAMBLE = textwrap.dedent(
    """
    import asyncio
    import os
    from unittest.mock import patch

    os.environ["LOGFIRE_SEND_TO_LOGFIRE"] = "False"
    os.environ["LOGFIRE_CONSOLE"] = "False"
    os.environ["LOGFIRE_IGNORE_NO_CONFIG"] = "True"

    import logfire

    from guard_core.core.events.logfire_handler import LogfireHandler

    class Config:
        logfire_service_name = "guard-core-test"
    """
)


def _run_snippet(preamble: str, body: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", preamble + "\n\n" + textwrap.dedent(body)],
        capture_output=True,
        text=True,
        timeout=BARRIER_TIMEOUT_S * 2,
    )


def test_a_second_warm_states_span_still_reaches_the_exporter_after_the_first_ends() -> (
    None
):
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first, second = OtelHandler(Config()), OtelHandler(Config())
            await first.start()
            await second.start()

            await first.stop()
            await second.send_event(EVENT)

            trace.get_tracer_provider().force_flush()
            spans = [s.name for s in exporters[0].get_finished_spans()]
            assert spans == ["guard.event.late"], spans

            await second.stop()

        asyncio.run(main())
        """,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_global_providers_are_shut_down_once_by_the_last_handler() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first, second = OtelHandler(Config()), OtelHandler(Config())
            await first.start()
            await second.start()
            tracer_provider = first._owned_tracer_provider
            meter_provider = first._owned_meter_provider
            tracer_provider.shutdown = MagicMock(wraps=tracer_provider.shutdown)
            meter_provider.shutdown = MagicMock(wraps=meter_provider.shutdown)

            await first.stop()
            tracer_provider.shutdown.assert_not_called()
            meter_provider.shutdown.assert_not_called()

            await second.stop()
            tracer_provider.shutdown.assert_called_once()
            meter_provider.shutdown.assert_called_once()

            await second.stop()
            await first.stop()
            tracer_provider.shutdown.assert_called_once()
            meter_provider.shutdown.assert_called_once()

        asyncio.run(main())
        """,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_logfire_is_shut_down_once_after_the_last_handler_ends() -> None:
    result = _run_snippet(
        _LOGFIRE_PREAMBLE,
        """
        async def main():
            first, second = LogfireHandler(Config()), LogfireHandler(Config())
            with patch.object(logfire, "shutdown") as shutdown:
                await first.start()
                await second.start()

                await first.stop()
                shutdown.assert_not_called()

                await second.stop()
                shutdown.assert_called_once()

                await second.stop()
                await first.stop()
                shutdown.assert_called_once()

        asyncio.run(main())
        """,
    )
    assert result.returncode == 0, result.stdout + result.stderr
