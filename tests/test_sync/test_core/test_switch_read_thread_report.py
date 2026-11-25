import io
import logging
import sys
import threading
import uuid
from collections.abc import Iterator
from unittest.mock import MagicMock, patch

import pytest

from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.models import SecurityConfig
from guard_core.sync.core.initialization.handler_initializer import (
    HandlerInitializer,
)
from guard_core.sync.handlers.cloud_handler import CloudManager
from guard_core.sync.testing import OfflineCloudIpStore
from tests.bounded_threads import assert_task_finished
from tests.switch_lock_guard import join_all, record_started_threads

_LOGGERS: list[logging.Logger] = []


class FailsStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(["198.51.100.7/32"])

    def get(self, provider: str) -> set[str] | None:
        raise ConnectionError("store unreachable")


class NoDownloaderStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(["198.51.100.7/32"])

    def get(self, provider: str) -> set[str] | None:
        raise DownloaderNotInstalledError("no httpx")


class RaisesOnTheOutageLine(logging.Filter):
    def __init__(self, error: BaseException) -> None:
        super().__init__()
        self.error = error

    def filter(self, record: logging.LogRecord) -> bool:
        raise self.error


@pytest.fixture(autouse=True)
def _release_the_loggers_of_the_test() -> Iterator[None]:
    yield
    while _LOGGERS:
        logger = _LOGGERS.pop()
        for log_filter in list(logger.filters):
            logger.removeFilter(log_filter)


def _manager_whose_log_writes_raise(error: BaseException) -> CloudManager:
    manager = CloudManager._fresh()
    manager.logger = logging.getLogger(f"switch.read.thread.{uuid.uuid4().hex}")
    _LOGGERS.append(manager.logger)
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    manager.logger.addFilter(RaisesOnTheOutageLine(error))
    return manager


def test_a_log_write_that_fails_in_the_read_thread_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert hook_calls == []
    assert "log filter failure" in capsys.readouterr().err


def test_a_failed_write_in_the_read_thread_writes_nothing_to_stdout_without_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", None)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert capsys.readouterr().out == ""


class StrRaises(RuntimeError):
    def __str__(self) -> str:
        raise ValueError("str of the error raises")


class BrokenStderr(io.StringIO):
    def write(self, text: str) -> int:
        raise OSError("stderr write raises")


def _closed_stderr() -> io.StringIO:
    stream = io.StringIO()
    stream.close()
    return stream


_STDERRS = {"closed": _closed_stderr, "write-raises": BrokenStderr}


def _the_error_of(kind: str) -> RuntimeError:
    return (
        StrRaises("x") if kind == "str-raises" else RuntimeError("log filter failure")
    )


@pytest.mark.parametrize("kind", ["closed", "write-raises", "str-raises"])
def test_a_failed_report_of_a_failed_write_is_swallowed(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", _STDERRS.get(kind, io.StringIO)())
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(_the_error_of(kind))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert hook_calls == []


def test_the_outcome_of_the_read_is_the_one_a_working_logger_books(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    store = FailsStore()
    manager._put_the_store_in_force(store, False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert manager._switch_read is not None
    assert manager._switch_read[0].is_set()
    assert manager._switch_failures == 1
    assert manager._switch_retry_store is store
    assert manager._switch_retry_at > 0.0
    assert manager.store_switched is True


def test_a_missing_downloader_is_raised_whatever_the_logger_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(NoDownloaderStore(), False, switched=True)

    with pytest.raises(DownloaderNotInstalledError):
        manager.adopt_switched_store_read(["AWS"])


def test_an_interrupt_raised_by_a_log_write_ends_the_read_thread(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hook_calls: list[threading.ExceptHookArgs] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", False)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(KeyboardInterrupt())
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert [call.exc_type for call in hook_calls] == [KeyboardInterrupt]


def test_a_failed_write_is_not_reported_when_raise_exceptions_is_off(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    started = record_started_threads(monkeypatch)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    manager.adopt_switched_store_read(["AWS"])
    join_all(started)

    assert capsys.readouterr().err == ""


class _FailingInitStore:
    def initialize_redis(self, *args: object, **kwargs: object) -> None:
        raise ValueError("init failed")


def test_a_failed_log_write_of_the_background_refresh_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))

    def failing_refresh() -> None:
        raise ValueError("refresh failed")

    manager.schedule_refresh({"AWS"}, 3600, refresh=failing_refresh)
    assert manager._refresh_task is not None
    manager._refresh_task.join(10)
    assert not manager._refresh_task.is_alive(), manager._refresh_task.name
    assert_task_finished(manager._refresh_task, 10)

    assert hook_calls == []
    assert "log filter failure" in capsys.readouterr().err


def test_a_failed_log_write_of_the_lazy_init_thread_never_reaches_the_thread_hook(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    hook_calls: list[object] = []
    monkeypatch.setattr(threading, "excepthook", hook_calls.append)
    monkeypatch.setattr(logging, "raiseExceptions", True)
    initializer = HandlerInitializer(
        SecurityConfig(
            enable_redis=False, lazy_init=True, block_cloud_providers={"AWS"}
        )
    )
    initializer.redis_handler = MagicMock()
    initializer.logger = _manager_whose_log_writes_raise(
        RuntimeError("log filter failure")
    ).logger

    with patch(
        "guard_core.sync.handlers.cloud_handler.cloud_handler_for",
        lambda _config: _FailingInitStore(),
    ):
        thread = threading.Thread(target=initializer._run_lazy_init_in_scope)
        thread.start()
        thread.join(10)
        assert not thread.is_alive(), thread.name
        assert_task_finished(thread, 10)

    assert hook_calls == []
    assert "log filter failure" in capsys.readouterr().err
