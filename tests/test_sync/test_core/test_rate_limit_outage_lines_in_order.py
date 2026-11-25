import logging
import re
import threading
from collections.abc import Iterator

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers import ratelimit_handler
from tests.bounded_threads import assert_task_finished


class _HoldsTheFirstWarning(logging.Handler):
    """Records every line; the first WARNING waits for ``go`` (and may raise)."""

    def __init__(self) -> None:
        super().__init__()
        self.messages: list[str] = []
        self.levels: list[str] = []
        self.entered = threading.Event()
        self.go = threading.Event()
        self.raises: BaseException | None = None
        self._held = False

    # No handler lock: a handler that holds its lock while it waits would hold every
    # other thread's line behind it, which is the logging module's own behavior and
    # not what these pins measure.
    def acquire(self) -> None:
        pass

    def release(self) -> None:
        pass

    def emit(self, record: logging.LogRecord) -> None:
        self.levels.append(record.levelname)
        self.messages.append(record.getMessage())
        if record.levelno == logging.WARNING and not self._held:
            self._held = True
            self.entered.set()
            self.go.wait(10)
            if self.raises is not None:
                raise self.raises


def _forget_the_outages() -> None:
    watch = ratelimit_handler._rate_limit_outage
    watch.outages = 0
    watch._outages.clear()


@pytest.fixture
def handler() -> Iterator[_HoldsTheFirstWarning]:
    held = _HoldsTheFirstWarning()
    logger = ratelimit_handler._by_ip_logger
    logger.addHandler(held)
    level = logger.level
    logger.setLevel(logging.INFO)
    _forget_the_outages()
    yield held
    held.go.set()
    logger.removeHandler(held)
    logger.setLevel(level)
    _forget_the_outages()


def _id_of(message: str) -> str:
    found = re.search(r"outage (\S+)\)", message)
    assert found is not None, message
    return found.group(1)


def _open_in_a_thread(
    config: SyncSecurityConfig, errors: list[BaseException]
) -> threading.Thread:
    def run() -> None:
        try:
            ratelimit_handler._warn_redis_fail_open_in_memory_fallback(config)
        except BaseException as error:
            errors.append(error)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    return thread


def _recover(config: SyncSecurityConfig) -> None:
    ratelimit_handler._redis_rate_limiting_answered(
        config, ratelimit_handler._by_ip_logger
    )


def test_a_recovery_booked_while_the_warning_is_written_carries_its_outage_id(
    handler: _HoldsTheFirstWarning,
) -> None:
    config = SyncSecurityConfig()
    opener = _open_in_a_thread(config, [])
    assert handler.entered.wait(10)

    _recover(config)
    assert handler.levels == ["WARNING", "INFO"]
    handler.go.set()
    opener.join(10)

    assert not opener.is_alive()
    assert _id_of(handler.messages[0]) == _id_of(handler.messages[1])


def test_a_raising_handler_raises_to_its_own_caller_and_the_recovery_is_written(
    handler: _HoldsTheFirstWarning,
) -> None:
    config = SyncSecurityConfig()
    errors: list[BaseException] = []
    handler.raises = RuntimeError("handler bug")
    opener = _open_in_a_thread(config, errors)
    assert handler.entered.wait(10)

    _recover(config)
    handler.go.set()
    opener.join(10)
    assert not opener.is_alive(), opener.name
    assert not opener.is_alive(), opener.name
    assert_task_finished(opener, 10)

    assert handler.levels == ["WARNING", "INFO"]
    assert [str(e) for e in errors] == ["handler bug"]


def test_one_apps_held_warning_holds_no_other_apps_lines(
    handler: _HoldsTheFirstWarning,
) -> None:
    held_app, other_app = SyncSecurityConfig(), SyncSecurityConfig()
    opener = _open_in_a_thread(held_app, [])
    assert handler.entered.wait(10)

    ratelimit_handler._warn_redis_fail_open_in_memory_fallback(other_app)
    _recover(other_app)

    assert handler.levels == ["WARNING", "WARNING", "INFO"]
    assert _id_of(handler.messages[1]) == _id_of(handler.messages[2])
    assert _id_of(handler.messages[0]) != _id_of(handler.messages[1])
    handler.go.set()
    opener.join(10)
    assert not opener.is_alive()
