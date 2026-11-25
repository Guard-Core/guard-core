import logging

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers import ratelimit_handler


def test_the_next_file_sees_no_outage_and_warns_for_a_fresh_app(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert ratelimit_handler._rate_limit_outage.outages == 0

    with caplog.at_level(logging.WARNING, logger=ratelimit_handler._by_ip_logger.name):
        ratelimit_handler._warn_redis_fail_open_in_memory_fallback(SyncSecurityConfig())

    assert [r.levelname for r in caplog.records] == ["WARNING"]
