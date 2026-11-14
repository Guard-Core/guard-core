import logging

import pytest

from guard_core.adapter_support import report_unwired_adapter
from guard_core.exceptions import MisconfigurationError
from guard_core.models import SyncSecurityConfig

_KIND = "adapter.middleware_unwired"
_MESSAGE = "The application settings hold no middleware, so this handler is unguarded."
_LOGGER = logging.getLogger("guard_core.models")


def _problems(record: logging.LogRecord) -> object:
    return getattr(record, "problems", None)


def _config(flag: bool) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_redis=False,
        rate_limit=10,
        ban_on_hostile_signals=False,
        fail_on_misconfiguration=flag,
    )


def test_no_config_refuses_with_the_kind() -> None:
    with pytest.raises(MisconfigurationError) as refused:
        report_unwired_adapter(None, _MESSAGE, logger=_LOGGER, stacklevel=1)

    assert [(p.kind, p.subject) for p in refused.value.problems] == [(_KIND, None)]
    assert _MESSAGE in str(refused.value)


def test_the_flag_on_refuses_with_the_kind() -> None:
    with pytest.raises(MisconfigurationError) as refused:
        report_unwired_adapter(_config(True), _MESSAGE, logger=_LOGGER, stacklevel=1)

    assert refused.value.kinds == [_KIND]


def test_the_flag_off_logs_one_warning_with_the_kind(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="guard_core.models"):
        report_unwired_adapter(_config(False), _MESSAGE, logger=_LOGGER, stacklevel=1)

    [record] = [r for r in caplog.records if _MESSAGE in r.getMessage()]
    assert _problems(record) == ((_KIND, None),)
