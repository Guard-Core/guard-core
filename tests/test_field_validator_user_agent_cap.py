import pytest

from guard_core._security_config_field_validators import (
    _validate_blocked_user_agents_value,
)
from guard_core._utils.user_agent_syntax import KIND_UNSUPPORTED_SYNTAX


def test_the_config_field_validator_reads_the_accepted_syntax_not_a_scan_cap() -> None:
    assert _validate_blocked_user_agents_value(["abc", r"curl/\d{1,3}"]) == [
        "abc",
        r"curl/\d{1,3}",
    ]


def test_the_config_field_validator_names_the_refusal_kind() -> None:
    with pytest.raises(ValueError, match=KIND_UNSUPPORTED_SYNTAX):
        _validate_blocked_user_agents_value([r"(a+)+$"])
