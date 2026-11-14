import pytest
from pydantic import ValidationError

from guard_core.core.validation.path_matching import (
    _has_routing_anomaly_in_any_decoding,
)
from guard_core.models import SecurityConfig


@pytest.mark.parametrize("path", ["/promo/100%", "/a/%zz/b", "/discount/50%off"])
def test_a_percent_that_starts_no_escape_is_a_plain_path(path: str) -> None:
    assert _has_routing_anomaly_in_any_decoding(path) is False


def test_a_literal_percent_exclude_path_is_accepted_an_encoded_dot_is_not() -> None:
    assert SecurityConfig(exclude_paths=["/promo/100%"]).exclude_paths == [
        "/promo/100%"
    ]
    with pytest.raises(ValidationError, match="dot segment"):
        SecurityConfig(exclude_paths=["/a/%2e%2e/b"])
