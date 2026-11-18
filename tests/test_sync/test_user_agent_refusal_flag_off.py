"""With fail_on_misconfiguration=False a refused blocked_user_agents pattern is dropped
with one warning (config, reassignment and the route decorator); with it on, each
raises with the refusal kind."""

import logging

import pytest
from pydantic import ValidationError

from guard_core.models import SyncSecurityConfig
from guard_core.sync.decorators import get_route_id
from guard_core.sync.decorators.base import BaseSecurityDecorator
from guard_core.sync.decorators.content_filtering import ContentFilteringMixin

KIND = "blocked_user_agents.unsupported_syntax"
MIXED = ["(a+)+$", "curl", "bot+x"]


class _Decorator(BaseSecurityDecorator, ContentFilteringMixin):
    pass


def _refusals(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if KIND in r.getMessage()]


def test_construction_drops_each_refused_pattern_with_one_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        config = SyncSecurityConfig(
            enable_redis=False,
            blocked_user_agents=MIXED,
            fail_on_misconfiguration=False,
        )

    assert config.blocked_user_agents == ["curl"]
    assert len(_refusals(caplog)) == 2


def test_construction_with_the_flag_on_raises_the_kind() -> None:
    with pytest.raises(ValidationError, match=KIND):
        SyncSecurityConfig(enable_redis=False, blocked_user_agents=MIXED)


def test_reassignment_follows_the_flag(caplog: pytest.LogCaptureFixture) -> None:
    off = SyncSecurityConfig(enable_redis=False, fail_on_misconfiguration=False)
    with caplog.at_level(logging.WARNING):
        off.blocked_user_agents = MIXED
    assert off.blocked_user_agents == ["curl"]
    assert len(_refusals(caplog)) == 2

    on = SyncSecurityConfig(enable_redis=False)
    with pytest.raises(ValueError, match=KIND):
        on.blocked_user_agents = MIXED


def test_the_route_decorator_follows_the_flag(caplog: pytest.LogCaptureFixture) -> None:
    on = _Decorator(SyncSecurityConfig(enable_redis=False))
    with pytest.raises(ValueError, match=KIND):
        on.block_user_agents(MIXED)

    off = _Decorator(
        SyncSecurityConfig(enable_redis=False, fail_on_misconfiguration=False)
    )
    with caplog.at_level(logging.WARNING):

        @off.block_user_agents(MIXED)
        def handler() -> None:
            return None

    route = off.get_route_config(get_route_id(handler))
    assert route is not None
    assert route.blocked_user_agents == ["curl"]
    assert len(_refusals(caplog)) == 2
