import logging
import sys
import threading
import uuid
from collections.abc import Iterator

import pytest

from guard_core.sync.handlers.cloud_handler import CloudManager
from guard_core.sync.testing import OfflineCloudIpStore
from tests.switch_lock_guard import join_all, record_started_threads

_LOGGERS: list[logging.Logger] = []


class FailsStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(["198.51.100.7/32"])

    def get(self, provider: str) -> set[str] | None:
        raise ConnectionError("store unreachable")


class RaisesOnTheOutageLine(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        raise RuntimeError("log filter failure")


@pytest.fixture(autouse=True)
def _release_the_loggers_of_the_test() -> Iterator[None]:
    yield
    while _LOGGERS:
        logger = _LOGGERS.pop()
        for log_filter in list(logger.filters):
            logger.removeFilter(log_filter)


def _manager_whose_log_writes_fail() -> CloudManager:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.read.thread.{uuid.uuid4().hex}")
    _LOGGERS.append(manager.logger)
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    manager.logger.addFilter(RaisesOnTheOutageLine())
    return manager


def test_a_log_write_that_fails_in_the_read_thread_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_fail()
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert hook_calls == []
    assert "log filter failure" in capsys.readouterr().err
    assert manager._switch_lines == ()
    assert not manager._switch_emitting


def test_a_failed_write_in_the_read_thread_writes_nothing_to_stdout_without_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", None)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_fail()
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert capsys.readouterr().out == ""
