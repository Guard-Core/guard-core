"""A process-global telemetry resource (the OpenTelemetry providers, the logfire
configuration) is shared by every handler of both trees: the last release flushes it
and never shuts it down, and a later start of either tree joins it again (LEDGER
6.1375, DESIGN-A2).

Each pin runs in its own interpreter: the global providers are set once per process."""

import subprocess
import sys
import textwrap

from tests.bounded_threads import BARRIER_TIMEOUT_S

_OTEL_PREAMBLE = textwrap.dedent(
    """
    import asyncio
    import io
    import threading
    import time
    from types import SimpleNamespace
    from unittest.mock import MagicMock, patch

    from opentelemetry import metrics, trace
    from opentelemetry.sdk.metrics.export import (
        ConsoleMetricExporter,
        PeriodicExportingMetricReader,
    )
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import (
        InMemorySpanExporter,
    )

    exporters = []
    metric_exports = []
    REAL_READER = PeriodicExportingMetricReader

    def fake_span_exporter(**_kwargs):
        exporter = InMemorySpanExporter()
        exporters.append(exporter)
        return exporter

    class CountingMetricExporter(ConsoleMetricExporter):
        def export(self, metrics_data, timeout_millis=10000, **kwargs):
            if any(
                sm.metrics
                for rm in metrics_data.resource_metrics
                for sm in rm.scope_metrics
            ):
                metric_exports.append(1)
            return super().export(metrics_data, timeout_millis, **kwargs)

    def fake_metric_exporter(**_kwargs):
        return CountingMetricExporter(out=io.StringIO())

    def fast_reader(exporter):
        return REAL_READER(exporter, export_interval_millis=100)

    for _module in (
        "guard_core.core.events.otel_handler",
        "guard_core.sync.core.events.otel_handler",
    ):
        for _name, _fake in (
            ("OTLPSpanExporter", fake_span_exporter),
            ("OTLPMetricExporter", fake_metric_exporter),
            ("PeriodicExportingMetricReader", fast_reader),
        ):
            patch(f"{_module}.{_name}", _fake).start()

    from guard_core.core.events.otel_handler import OtelHandler
    from guard_core.sync.core.events.otel_handler import (
        OtelHandler as SyncOtelHandler,
    )

    class Config:
        otel_service_name = "guard-core-test"
        otel_exporter_endpoint = "http://localhost:4318"
        otel_resource_attributes: dict = {}

    def event(name):
        return SimpleNamespace(event_type=name, metadata={})

    def spans():
        return [s.name for e in exporters for s in e.get_finished_spans()]

    def spy_tracer_provider():
        provider = trace.get_tracer_provider()
        provider.shutdown = MagicMock(wraps=provider.shutdown)
        provider.force_flush = MagicMock(wraps=provider.force_flush)
        return provider
    """
)

_LOGFIRE_PREAMBLE = textwrap.dedent(
    """
    import asyncio
    import os
    import threading
    from unittest.mock import patch

    os.environ["LOGFIRE_SEND_TO_LOGFIRE"] = "False"
    os.environ["LOGFIRE_CONSOLE"] = "False"
    os.environ["LOGFIRE_IGNORE_NO_CONFIG"] = "True"

    import logfire

    from guard_core.core.events.logfire_handler import LogfireHandler
    from guard_core.sync.core.events.logfire_handler import (
        LogfireHandler as SyncLogfireHandler,
    )

    class Config:
        logfire_service_name = "guard-core-test"
    """
)


def _run_snippet(preamble: str, body: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-c", preamble + "\n\n" + textwrap.dedent(body)],
        capture_output=True,
        text=True,
        timeout=BARRIER_TIMEOUT_S * 4,
    )


def _passes(result: subprocess.CompletedProcess[str]) -> None:
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_second_warm_states_span_still_reaches_the_exporter_after_the_first() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first, second = OtelHandler(Config()), OtelHandler(Config())
            await first.start()
            await second.start()

            await first.stop()
            await second.send_event(event("late"))

            trace.get_tracer_provider().force_flush()
            assert spans() == ["guard.event.late"], spans()

            await second.stop()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_a_sync_handlers_span_survives_the_async_handlers_stop() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first = OtelHandler(Config())
            await first.start()
            second = SyncOtelHandler(Config())
            second.start()

            await first.stop()
            second.send_event(event("sync-after"))

            trace.get_tracer_provider().force_flush()
            assert spans() == ["guard.event.sync-after"], spans()
            second.stop()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_a_handler_of_either_tree_started_after_every_stop_still_exports() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first = OtelHandler(Config())
            await first.start()
            await first.stop()

            sync_later = SyncOtelHandler(Config())
            sync_later.start()
            assert sync_later._owned_tracer_provider is None
            sync_later.send_event(event("sync-later"))
            trace.get_tracer_provider().force_flush()
            assert spans() == ["guard.event.sync-later"], spans()
            sync_later.stop()

            async_later = OtelHandler(Config())
            await async_later.start()
            await async_later.send_event(event("async-later"))
            trace.get_tracer_provider().force_flush()
            assert spans() == [
                "guard.event.sync-later",
                "guard.event.async-later",
            ], spans()
            await async_later.stop()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_the_last_release_flushes_buffered_spans_and_shuts_nothing_down() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first = OtelHandler(Config())
            await first.start()
            second = SyncOtelHandler(Config())
            second.start()
            provider = spy_tracer_provider()

            await first.send_event(event("buffered"))
            assert spans() == [], "the batch processor holds the span until a flush"
            await first.stop()
            provider.force_flush.assert_not_called()
            second.stop()

            assert spans() == ["guard.event.buffered"], spans()
            provider.force_flush.assert_called_once()
            provider.shutdown.assert_not_called()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_the_providers_are_flushed_once_by_the_last_handler_not_shut_down() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first, second = OtelHandler(Config()), OtelHandler(Config())
            await first.start()
            await second.start()
            tracer_provider = spy_tracer_provider()
            meter_provider = metrics.get_meter_provider()
            meter_provider.shutdown = MagicMock(wraps=meter_provider.shutdown)
            meter_provider.force_flush = MagicMock(wraps=meter_provider.force_flush)

            await first.stop()
            tracer_provider.force_flush.assert_not_called()
            meter_provider.force_flush.assert_not_called()

            await second.stop()
            tracer_provider.force_flush.assert_called_once()
            meter_provider.force_flush.assert_called_once()

            await second.stop()
            await first.stop()
            tracer_provider.force_flush.assert_called_once()
            tracer_provider.shutdown.assert_not_called()
            meter_provider.shutdown.assert_not_called()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_logfire_is_flushed_by_the_last_handler_of_either_tree_never_shut_down() -> (
    None
):
    result = _run_snippet(
        _LOGFIRE_PREAMBLE,
        """
        async def main():
            first = LogfireHandler(Config())
            second = SyncLogfireHandler(Config())
            with (
                patch.object(logfire, "shutdown") as shutdown,
                patch.object(logfire, "force_flush") as force_flush,
            ):
                await first.start()
                second.start()

                await first.stop()
                force_flush.assert_not_called()

                second.stop()
                force_flush.assert_called_once()

                later = LogfireHandler(Config())
                with patch.object(logfire, "configure") as configure:
                    await later.start()
                    configure.assert_not_called()
                await later.stop()
                assert force_flush.call_count == 2

                await first.stop()
                second.stop()
                assert force_flush.call_count == 2
                shutdown.assert_not_called()

        asyncio.run(main())
        """,
    )
    _passes(result)


_BARRIER_OTEL = """
async def main():
    from guard_core._shared_telemetry_users import (
        SHARED_METER_PROVIDER,
        SHARED_TRACER_PROVIDER,
    )

    for iteration in range(200):
        barrier = threading.Barrier(2, timeout=%(timeout)d)
        async_handler, sync_handler = OtelHandler(Config()), SyncOtelHandler(Config())
        errors = []

        def start_sync():
            try:
                barrier.wait()
                sync_handler.start()
            except BaseException as error:
                errors.append(error)

        worker = threading.Thread(target=start_sync)
        worker.start()
        barrier.wait()
        await async_handler.start()
        worker.join(%(timeout)d)
        assert errors == [] and not worker.is_alive(), errors
        counts = (SHARED_TRACER_PROVIDER.users, SHARED_METER_PROVIDER.users)
        assert counts == (2, 2), (iteration, counts)

        provider = trace.get_tracer_provider()
        provider.shutdown = MagicMock(wraps=provider.shutdown)
        provider.force_flush = MagicMock(wraps=provider.force_flush)
        await async_handler.stop()
        sync_handler.stop()
        provider.shutdown.assert_not_called()
        provider.force_flush.assert_called_once()
        assert SHARED_TRACER_PROVIDER.users == 0

asyncio.run(main())
"""

_BARRIER_LOGFIRE = """
async def main():
    from guard_core._shared_telemetry_users import LOGFIRE_CONFIG_USERS

    with (
        patch.object(logfire, "shutdown") as shutdown,
        patch.object(logfire, "force_flush") as force_flush,
    ):
        for iteration in range(200):
            barrier = threading.Barrier(2, timeout=%(timeout)d)
            async_handler = LogfireHandler(Config())
            sync_handler = SyncLogfireHandler(Config())
            errors = []

            def start_sync():
                try:
                    barrier.wait()
                    sync_handler.start()
                except BaseException as error:
                    errors.append(error)

            worker = threading.Thread(target=start_sync)
            worker.start()
            barrier.wait()
            await async_handler.start()
            worker.join(%(timeout)d)
            assert errors == [] and not worker.is_alive(), errors
            counts = [users for _config, users in LOGFIRE_CONFIG_USERS.values()]
            assert counts == [2], (iteration, counts)

            force_flush.reset_mock()
            await async_handler.stop()
            sync_handler.stop()
            force_flush.assert_called_once()
            shutdown.assert_not_called()

asyncio.run(main())
"""


def test_a_concurrent_sync_and_async_otel_start_counts_two_every_time() -> None:
    result = _run_snippet(
        _OTEL_PREAMBLE, _BARRIER_OTEL % {"timeout": BARRIER_TIMEOUT_S}
    )
    _passes(result)


def test_a_concurrent_sync_and_async_logfire_start_counts_two_every_time() -> None:
    result = _run_snippet(
        _LOGFIRE_PREAMBLE, _BARRIER_LOGFIRE % {"timeout": BARRIER_TIMEOUT_S}
    )
    _passes(result)


def test_guards_metric_reader_is_removed_at_the_last_release_and_added_on_rejoin() -> (
    None
):
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        async def main():
            first = OtelHandler(Config())
            await first.start()
            first._request_counter.add(1)
            await first.stop()

            time.sleep(0.2)
            metric_exports.clear()
            time.sleep(0.5)
            assert metric_exports == [], "an export after the last release"

            later = SyncOtelHandler(Config())
            later.start()
            later._request_counter.add(1)
            time.sleep(0.5)
            assert metric_exports, "the rejoining handler's data was never exported"
            later.stop()

        asyncio.run(main())
        """,
    )
    _passes(result)


def test_repeated_stop_and_start_cycles_across_both_trees_keep_one_of_each_worker() -> (
    None
):
    result = _run_snippet(
        _OTEL_PREAMBLE,
        """
        def workers():
            names = [t.name for t in threading.enumerate()]
            return (
                sum("BatchSpanRecordProcessor" in n for n in names),
                sum("PeriodicExportingMetricReader" in n for n in names),
            )

        async def main():
            for cycle in range(6):
                if cycle % 2:
                    handler = SyncOtelHandler(Config())
                    handler.start()
                else:
                    handler = OtelHandler(Config())
                    await handler.start()
                assert workers() == (1, 1), (cycle, "running", workers())
                if cycle % 2:
                    handler.stop()
                else:
                    await handler.stop()
                assert workers() == (1, 0), (cycle, "stopped", workers())

        asyncio.run(main())
        """,
    )
    _passes(result)
