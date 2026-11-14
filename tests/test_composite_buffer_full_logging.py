import logging
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch

import pytest

from guard_core.core.events.composite_handler import CompositeAgentHandler


class BufferFullError(Exception):
    pass


class _Records(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def records() -> Iterator[_Records]:
    target = _Records()
    engine_logger = logging.getLogger("guard_core")
    engine_logger.addHandler(target)
    try:
        yield target
    finally:
        engine_logger.removeHandler(target)


def _composite(error: Exception) -> CompositeAgentHandler:
    agent = AsyncMock()
    agent.send_event = AsyncMock(side_effect=error)
    agent.send_metric = AsyncMock(side_effect=error)
    return CompositeAgentHandler([agent])


async def test_a_full_agent_buffer_logs_one_warning_per_window_without_a_traceback(
    records: _Records,
) -> None:
    composite = _composite(BufferFullError("Event buffer full at maxlen=1"))

    for _ in range(50):
        await composite.send_event(object())

    assert [r.levelno for r in records.records] == [logging.WARNING]
    (record,) = records.records
    assert record.exc_info is None
    message = record.getMessage()
    assert "buffer_overflow_policy is 'raise'" in message
    assert "dropped" in message
    assert "'drop' or 'block'" in message


async def test_a_full_agent_buffer_warns_again_in_the_next_window(
    records: _Records,
) -> None:
    composite = _composite(BufferFullError("full"))
    clock = [1000.0]

    with patch("guard_core._utils.sampling.time.monotonic", lambda: clock[0]):
        await composite.send_event(object())
        await composite.send_event(object())
        clock[0] += 301.0
        await composite.send_event(object())

    assert [r.levelno for r in records.records] == [logging.WARNING] * 2


async def test_events_and_metrics_each_get_their_own_warning(
    records: _Records,
) -> None:
    composite = _composite(BufferFullError("full"))

    await composite.send_event(object())
    await composite.send_metric(object())
    await composite.send_metric(object())

    kinds = [r.getMessage().split()[2] for r in records.records]
    assert kinds == ["event", "metric"]


async def test_any_other_agent_error_keeps_its_traceback_every_time(
    records: _Records,
) -> None:
    composite = _composite(RuntimeError("agent down"))

    for _ in range(3):
        await composite.send_event(object())
    await composite.send_metric(object())

    assert [r.levelno for r in records.records] == [logging.ERROR] * 4
    assert all(r.exc_info is not None for r in records.records)
    assert records.records[0].getMessage() == "handler.send_event failed"
    assert records.records[3].getMessage() == "handler.send_metric failed"
