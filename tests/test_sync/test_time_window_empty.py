import logging
from datetime import datetime, timezone, tzinfo
from unittest.mock import Mock

import pytest

from guard_core._misconfiguration_kinds import KINDS
from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.time_window import time_window_allows
from guard_core.sync.decorators import SecurityDecorator, get_route_id

EMPTY = ("9:00", "09:00")


def _decorate(start: str, end: str, **flag: bool) -> tuple[SecurityDecorator, object]:
    decorator = SecurityDecorator(SyncSecurityConfig(enable_redis=False, **flag))

    def route() -> None:
        pass

    return decorator, decorator.time_window(start, end)(route)


def _at(hour: int, minute: int) -> "type[datetime]":
    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> "Clock":
            return cls(2026, 7, 1, hour, minute, 0, tzinfo=timezone.utc)

    return Clock


def test_the_kind_is_registered_as_an_error() -> None:
    assert KINDS["decorator.time_window.empty"].severity == "error"


@pytest.mark.parametrize("pair", [("09:00", "09:00"), EMPTY, ("0:00", "00:00")])
def test_decoration_with_the_flag_on_raises_naming_route_and_both_values(
    pair: tuple[str, str],
) -> None:
    with pytest.raises(ValueError) as caught:
        _decorate(*pair, fail_on_misconfiguration=True)

    message = str(caught.value)
    assert "route" in message
    assert repr(pair[0]) in message and repr(pair[1]) in message
    assert "window is empty" in message


def test_decoration_with_the_flag_on_leaves_no_route_config() -> None:
    decorator = SecurityDecorator(
        SyncSecurityConfig(enable_redis=False, fail_on_misconfiguration=True)
    )

    def route() -> None:
        pass

    with pytest.raises(ValueError):
        decorator.time_window(*EMPTY)(route)
    assert decorator._route_configs == {}


def test_decoration_with_the_flag_off_warns_once_and_the_route_denies(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        decorator, route = _decorate(*EMPTY, fail_on_misconfiguration=False)

    empties = [r for r in caplog.records if "window is empty" in r.getMessage()]
    assert len(empties) == 1
    assert empties[0].levelno >= logging.WARNING
    restrictions = decorator._route_configs[get_route_id(route)].time_restrictions
    assert restrictions is not None
    for hour, minute in ((0, 0), (9, 0), (12, 30), (23, 59)):
        assert time_window_allows(restrictions, Mock(), _at(hour, minute).now) is False


def test_decoration_with_the_flag_unset_refuses_the_empty_window() -> None:
    with pytest.raises(ValueError, match="window is empty"):
        _decorate(*EMPTY)


@pytest.mark.parametrize("pair", [("09:00", "10:00"), ("22:00", "02:00")])
def test_a_non_empty_window_reports_nothing(
    pair: tuple[str, str], caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG, logger="guard_core"):
        _decorate(*pair, fail_on_misconfiguration=True)

    assert not [r for r in caplog.records if "empty" in r.getMessage()]


def test_the_request_time_empty_window_denies_with_one_error_per_denied_request() -> (
    None
):
    logger = Mock()
    baseline = Mock()
    empty = {"start": "9:00", "end": "09:00"}
    broken = {"start": "09:00"}
    for _ in range(1000):
        assert time_window_allows(empty, logger, _at(9, 0).now) is False
        assert time_window_allows(broken, baseline, _at(9, 0).now) is False

    assert logger.error.call_count == baseline.error.call_count == 1000
    line = logger.error.call_args.args[0]
    assert "ValueError, request denied" in line
    assert "'start': '9:00', 'end': '09:00'" in line


def test_a_valid_window_logs_nothing_at_request_time() -> None:
    logger = Mock()
    assert time_window_allows({"start": "09:00", "end": "10:00"}, logger, _at(9, 5).now)
    assert not time_window_allows(
        {"start": "09:00", "end": "10:00"}, logger, _at(10, 0).now
    )
    logger.error.assert_not_called()
