import pytest
from pydantic import ValidationError

from guard_core.decorators import SecurityDecorator
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

_MALFORMED = "("


def test_a_malformed_blocked_user_agent_is_refused_when_the_config_is_built() -> None:
    with pytest.raises(ValidationError, match="blocked_user_agents pattern rejected"):
        SecurityConfig(blocked_user_agents=[_MALFORMED])


def test_a_malformed_route_user_agent_pattern_is_refused_at_decoration() -> None:
    decorator = SecurityDecorator(SecurityConfig())

    with pytest.raises(ValueError, match="blocked_user_agents pattern rejected"):
        decorator.block_user_agents([_MALFORMED])


async def test_a_malformed_custom_pattern_is_refused_and_never_installed() -> None:
    manager = SusPatternsManager(SecurityConfig())

    assert await manager.add_pattern(_MALFORMED, custom=True) is False
    assert _MALFORMED not in manager.custom_patterns
    assert all(row[0].pattern != _MALFORMED for row in manager.compiled_custom_patterns)
