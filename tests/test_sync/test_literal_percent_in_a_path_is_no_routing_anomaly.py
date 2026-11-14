import pytest
from pydantic import ValidationError

from guard_core.models import SyncSecurityConfig
from guard_core.sync.core.validation.path_matching import (
    _has_routing_anomaly_in_any_decoding,
)


@pytest.mark.parametrize("path", ["/promo/100%", "/a/%zz/b", "/discount/50%off"])
def test_a_percent_that_starts_no_escape_is_a_plain_path(path: str) -> None:
    assert _has_routing_anomaly_in_any_decoding(path) is False


def test_a_literal_percent_exclude_path_is_accepted_an_encoded_dot_is_not() -> None:
    assert SyncSecurityConfig(exclude_paths=["/promo/100%"]).exclude_paths == [
        "/promo/100%"
    ]
    with pytest.raises(ValidationError, match="dot segment"):
        SyncSecurityConfig(exclude_paths=["/a/%2e%2e/b"])
