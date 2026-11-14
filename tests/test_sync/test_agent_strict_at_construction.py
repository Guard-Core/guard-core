import logging
import sys
from typing import Any

import pytest
from pydantic import BaseModel, Field, ValidationError

from guard_core.models import SecurityConfig, SyncSecurityConfig

AGENT: dict[str, Any] = {
    "enable_redis": False,
    "enable_agent": True,
    "agent_api_key": "k" * 24,
}


@pytest.mark.parametrize("flag", [True, False])
def test_a_strict_agent_without_the_package_raises_at_construction(
    monkeypatch: pytest.MonkeyPatch, flag: bool
) -> None:
    monkeypatch.setitem(sys.modules, "guard_agent", None)

    with pytest.raises(ValidationError, match="guard-agent is not installed"):
        SyncSecurityConfig(agent_strict=True, fail_on_misconfiguration=flag, **AGENT)


def test_a_strict_agent_the_package_rejects_raises_at_construction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import guard_agent

    def refuse(**_: object) -> None:
        raise ValueError("endpoint is not a URL")

    monkeypatch.setattr(guard_agent, "AgentConfig", refuse)

    with pytest.raises(ValidationError, match="endpoint is not a URL"):
        SyncSecurityConfig(agent_strict=True, **AGENT)


def test_a_strict_agent_with_no_agent_config_raises_at_construction(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(SecurityConfig, "to_agent_config", lambda self: None)

    with pytest.raises(ValidationError, match="no agent configuration"):
        SyncSecurityConfig(agent_strict=True, **AGENT)


def test_a_non_strict_agent_without_the_package_still_builds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "guard_agent", None)

    assert SyncSecurityConfig(**AGENT).enable_agent is True


def test_a_strict_agent_without_the_agent_enabled_builds() -> None:
    assert (
        SyncSecurityConfig(enable_redis=False, agent_strict=True).agent_strict is True
    )


def test_a_strict_agent_the_package_accepts_builds() -> None:
    assert SyncSecurityConfig(agent_strict=True, **AGENT).agent_strict is True


def test_turning_strict_on_later_refuses_an_unusable_agent(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "guard_agent", None)
    config = SyncSecurityConfig(**AGENT)

    with pytest.raises(ValueError, match="guard-agent is not installed"):
        config.agent_strict = True


SECRET = "sk-SECRET"


def test_a_rejected_agent_key_never_reaches_the_construction_error(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import guard_agent

    class Strict(BaseModel):
        api_key: str = Field(min_length=10)

    monkeypatch.setattr(guard_agent, "AgentConfig", lambda **kw: Strict(**kw))

    with caplog.at_level(logging.DEBUG), pytest.raises(ValueError) as error:
        SyncSecurityConfig(
            enable_redis=False,
            enable_agent=True,
            agent_api_key=SECRET,
            agent_strict=True,
        )

    assert "api_key" in str(error.value)
    assert SECRET not in str(error.value)
    assert SECRET not in caplog.text
