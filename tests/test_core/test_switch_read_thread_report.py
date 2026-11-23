import asyncio
import gc
import io
import logging
import sys
import uuid
from collections.abc import Iterator
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.exceptions import DownloaderNotInstalledError
from guard_core.handlers.cloud_handler import CloudManager
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore

_LOGGERS: list[logging.Logger] = []


class FailsStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(["198.51.100.7/32"])

    async def get(self, provider: str) -> set[str] | None:
        raise ConnectionError("store unreachable")


class NoDownloaderStore(OfflineCloudIpStore):
    def __init__(self) -> None:
        super().__init__(["198.51.100.7/32"])

    async def get(self, provider: str) -> set[str] | None:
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
    manager.logger = logging.getLogger(f"switch.read.task.{uuid.uuid4().hex}")
    _LOGGERS.append(manager.logger)
    manager.logger.propagate = False
    manager.logger.setLevel(logging.DEBUG)
    manager.logger.addFilter(RaisesOnTheOutageLine(error))
    return manager


async def test_a_log_write_that_fails_in_the_read_task_reaches_no_handler_of_the_loop(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reached_the_loop: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(
        lambda _loop, context: reached_the_loop.append(context)
    )
    monkeypatch.setattr(logging, "raiseExceptions", True)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)
    manager._SWITCH_READ_BOUND_SECONDS = 0.0

    await manager.adopt_switched_store_read(["AWS"])
    await asyncio.sleep(0.05)
    manager._switch_reads.clear()
    gc.collect()

    assert reached_the_loop == []
    assert "log filter failure" in capsys.readouterr().err


async def test_a_failed_write_in_the_read_task_writes_nothing_to_stdout_without_stderr(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", None)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    await manager.adopt_switched_store_read(["AWS"])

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
async def test_a_failed_report_of_a_failed_write_is_swallowed(
    monkeypatch: pytest.MonkeyPatch, kind: str
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", True)
    monkeypatch.setattr(sys, "stderr", _STDERRS.get(kind, io.StringIO)())
    manager = _manager_whose_log_writes_raise(_the_error_of(kind))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    await manager.adopt_switched_store_read(["AWS"])


async def test_the_outcome_of_the_read_is_the_one_a_working_logger_books(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    store = FailsStore()
    manager._put_the_store_in_force(store, False, switched=True)

    await manager.adopt_switched_store_read(["AWS"])

    assert manager._switch_failures == 1
    assert manager._switch_retry_store is store
    assert manager._switch_retry_at > 0.0
    assert manager.store_switched is True
    assert manager._switch_reads[asyncio.get_running_loop()][0].done()


async def test_a_missing_downloader_is_raised_whatever_the_logger_does(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(NoDownloaderStore(), False, switched=True)

    with pytest.raises(DownloaderNotInstalledError):
        await manager.adopt_switched_store_read(["AWS"])


async def test_a_cancelled_read_task_ends_cancelled_through_a_log_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    manager = _manager_whose_log_writes_raise(asyncio.CancelledError())
    manager._put_the_store_in_force(FailsStore(), False, switched=True)
    manager._SWITCH_READ_BOUND_SECONDS = 0.0

    await manager.adopt_switched_store_read(["AWS"])
    task = manager._switch_reads[asyncio.get_running_loop()][0]
    await asyncio.wait({task}, timeout=2)

    assert task.cancelled()


async def test_a_failed_write_is_not_reported_when_raise_exceptions_is_off(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(logging, "raiseExceptions", False)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))
    manager._put_the_store_in_force(FailsStore(), False, switched=True)

    await manager.adopt_switched_store_read(["AWS"])

    assert capsys.readouterr().err == ""


class _FailingInitStore:
    async def initialize_redis(self, *args: object, **kwargs: object) -> None:
        raise ValueError("init failed")


async def test_a_failed_log_write_of_the_background_refresh_reaches_no_loop_handler(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reached_the_loop: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(
        lambda _loop, context: reached_the_loop.append(context)
    )
    monkeypatch.setattr(logging, "raiseExceptions", True)
    manager = _manager_whose_log_writes_raise(RuntimeError("log filter failure"))

    async def failing_refresh() -> None:
        raise ValueError("refresh failed")

    await manager.schedule_refresh({"AWS"}, 3600, refresh=failing_refresh)
    task = manager._refresh_task
    assert task is not None
    await asyncio.wait({task}, timeout=5)
    del task
    manager._refresh_task = None
    gc.collect()
    await asyncio.sleep(0)

    assert reached_the_loop == []
    assert "log filter failure" in capsys.readouterr().err


async def test_a_failed_log_write_of_the_lazy_init_task_reaches_no_loop_handler(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    reached_the_loop: list[dict[str, Any]] = []
    asyncio.get_running_loop().set_exception_handler(
        lambda _loop, context: reached_the_loop.append(context)
    )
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
        "guard_core.handlers.cloud_handler.cloud_handler_for",
        lambda _config: _FailingInitStore(),
    ):
        task = asyncio.create_task(initializer._run_lazy_init_in_scope())
        await asyncio.wait({task}, timeout=5)
    del task
    gc.collect()
    await asyncio.sleep(0)

    assert reached_the_loop == []
    assert "log filter failure" in capsys.readouterr().err
