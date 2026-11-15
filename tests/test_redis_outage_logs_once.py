import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from redis.exceptions import RedisError

from guard_core.handlers import ratelimit_handler
from guard_core.handlers.ratelimit_handler import (
    RateLimitTier,
    RateLimitVerdict,
    _redis_tier_verdict,
)
from guard_core.handlers.redis_handler import RedisHandlerBase
from guard_core.models import SecurityConfig

IP = "198.51.100.60"
TIERS = [RateLimitTier("global", 5, 60)]
WARNING = "Redis unavailable for rate limiting"
RECOVERY = "Redis rate limiting recovered"


class _Redis(RedisHandlerBase):
    """Fails every connection while ``down`` is set, serves one otherwise."""

    def __init__(self, failure: Exception | None = None) -> None:
        super().__init__(SecurityConfig(enable_redis=True, redis_prefix="outage:"))
        self.down = False
        self.failure = failure or RedisError("down")

    @asynccontextmanager
    async def get_connection(self) -> AsyncIterator[Any]:
        if self.down:
            raise self.failure
        yield MagicMock()


async def _requests(
    handler: _Redis, logger: logging.Logger, count: int, *, fail_open: bool = True
) -> None:
    allowed = AsyncMock(return_value=RateLimitVerdict(None))
    with patch.object(ratelimit_handler, "_pipeline_tiers_verdict", allowed):
        for _ in range(count):
            await _redis_tier_verdict(handler, logger, IP, TIERS, None, None, fail_open)


def _lines(caplog: pytest.LogCaptureFixture, text: str) -> list[str]:
    return [r.getMessage() for r in caplog.records if text in r.getMessage()]


async def test_two_outages_warn_twice_and_log_one_recovery_over_many_requests(
    caplog: pytest.LogCaptureFixture,
) -> None:
    handler = _Redis()
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    with caplog.at_level(logging.INFO, logger=logger.name):
        handler.down = True
        await _requests(handler, logger, 50)
        handler.down = False
        await _requests(handler, logger, 50)
        handler.down = True
        await _requests(handler, logger, 50)

    assert (len(_lines(caplog, WARNING)), len(_lines(caplog, RECOVERY))) == (2, 1)
    assert len(caplog.records) == 3


async def test_a_site_that_never_succeeds_again_warns_once_and_never_recovers(
    caplog: pytest.LogCaptureFixture,
) -> None:
    handler = _Redis()
    handler.down = True
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    with caplog.at_level(logging.INFO, logger=logger.name):
        await _requests(handler, logger, 500)

    assert (len(_lines(caplog, WARNING)), len(_lines(caplog, RECOVERY))) == (1, 0)


async def test_each_app_warns_and_recovers_for_its_own_outage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    first, second = _Redis(), _Redis()
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    with caplog.at_level(logging.INFO, logger=logger.name):
        first.down = second.down = True
        await _requests(first, logger, 5)
        await _requests(second, logger, 5)
        assert len(_lines(caplog, WARNING)) == 2
        first.down = False
        await _requests(first, logger, 5)
        await _requests(second, logger, 5)
        assert len(_lines(caplog, RECOVERY)) == 1
        second.down = False
        await _requests(second, logger, 5)

    assert len(_lines(caplog, RECOVERY)) == 2


async def test_a_fail_closed_failure_still_raises_and_opens_no_outage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from guard_core.exceptions import GuardRedisError

    handler = _Redis()
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    handler.down = True
    with caplog.at_level(logging.INFO, logger=logger.name):
        for _ in range(3):
            with pytest.raises(GuardRedisError):
                await _requests(handler, logger, 1, fail_open=False)
        handler.down = False
        await _requests(handler, logger, 3)

    assert _lines(caplog, WARNING) == []
    assert _lines(caplog, RECOVERY) == []


async def test_an_error_that_is_not_a_redis_error_is_one_outage_too(
    caplog: pytest.LogCaptureFixture,
) -> None:
    handler = _Redis(ValueError("odd"))
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    with caplog.at_level(logging.INFO, logger=logger.name):
        handler.down = True
        await _requests(handler, logger, 30)
        handler.failure = RedisError("down")
        await _requests(handler, logger, 30)
        handler.down = False
        await _requests(handler, logger, 30)

    assert (len(_lines(caplog, WARNING)), len(_lines(caplog, RECOVERY))) == (1, 1)
