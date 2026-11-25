from datetime import datetime, timezone, tzinfo
from unittest.mock import Mock

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.time_window import time_window_allows
from guard_core.sync.core.checks.implementations import time_window as check_module
from guard_core.sync.core.checks.implementations.time_window import TimeWindowCheck
from guard_core.sync.core.validation import validator as validator_module
from guard_core.sync.core.validation.validator import RequestValidator

DAY = {"start": "09:00", "end": "10:00"}
NIGHT = {"start": "22:00", "end": "02:00"}
CASES = [
    (DAY, (8, 59, 59), False),
    (DAY, (9, 0, 0), True),
    (DAY, (9, 59, 59), True),
    (DAY, (10, 0, 0), False),
    (DAY, (10, 0, 30), False),
    (NIGHT, (21, 59, 59), False),
    (NIGHT, (22, 0, 0), True),
    (NIGHT, (23, 59, 59), True),
    (NIGHT, (0, 0, 0), True),
    (NIGHT, (1, 59, 59), True),
    (NIGHT, (2, 0, 0), False),
    (NIGHT, (2, 0, 30), False),
    ({"start": "09:00", "end": "09:00"}, (9, 0, 0), False),
]


def _clock(at: tuple[int, int, int]) -> type[datetime]:
    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> "Clock":
            return cls(2026, 7, 1, *at, tzinfo=timezone.utc)

    return Clock


@pytest.mark.parametrize(("window", "at", "expected"), CASES)
def test_the_window_is_half_open_start_in_end_out(
    window: dict[str, str], at: tuple[int, int, int], expected: bool
) -> None:
    clock = _clock(at)
    assert time_window_allows(window, Mock(), clock.now) is expected


@pytest.mark.parametrize(("window", "at", "expected"), CASES)
def test_the_time_window_check_uses_the_half_open_window(
    monkeypatch: pytest.MonkeyPatch,
    window: dict[str, str],
    at: tuple[int, int, int],
    expected: bool,
) -> None:
    monkeypatch.setattr(check_module, "datetime", _clock(at))
    middleware = Mock()
    middleware.config = SyncSecurityConfig(enable_redis=False)
    check = TimeWindowCheck(middleware)

    assert check._check_time_window(window) is expected


@pytest.mark.parametrize(("window", "at", "expected"), CASES)
def test_the_legacy_validator_uses_the_half_open_window(
    monkeypatch: pytest.MonkeyPatch,
    window: dict[str, str],
    at: tuple[int, int, int],
    expected: bool,
) -> None:
    monkeypatch.setattr(validator_module, "datetime", _clock(at))
    context = Mock()
    context.config = SyncSecurityConfig(enable_redis=False)
    validator = RequestValidator(context)

    assert validator.check_time_window(window) is expected
