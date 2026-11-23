"""Pins for rows 6.1263 (backup-tilde forms lost since f5e81ca9) and 6.1271 (processed
length keeps comment markers). Each expected value is v4.4.0's, measured on the same
inputs; each pin is red on 441ad1fb and green on the fixed head."""

import pytest

from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt

CLIENT = "203.0.113.9"


class _State:
    pass


class _Request:
    method = "POST"
    client_host = CLIENT
    url_scheme = "https"

    def __init__(self, path: str, query: dict[str, str], body: str) -> None:
        self.url_path = path
        self.url_full = "https://t" + path
        self._body = body.encode()
        self.query_params = query
        self.headers = {
            "user-agent": "x/1",
            "accept": "*/*",
            "content-type": "text/plain",
            "content-length": str(len(self._body)),
        }
        self._state = _State()

    def url_replace_scheme(self, scheme: str) -> str:
        return self.url_full

    async def body(self) -> bytes:
        return self._body

    state = property(lambda self: self._state)
    scope = property(lambda self: {})


@pytest.fixture
def manager(monkeypatch: pytest.MonkeyPatch) -> SusPatternsManager:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    return SusPatternsManager(SecurityConfig(enable_redis=False))


# v4.4.0 verdicts (query, body) of detect_penetration_attempt, measured on 4.4.0.
BACKUP_TILDE_FORMS_V440 = [
    "\\100.64.0.1~",
    "#100.64.0.1~",
    "x\\100.64.0.1~",
]


@pytest.mark.parametrize("value", BACKUP_TILDE_FORMS_V440)
async def test_a_backup_tilde_form_in_a_query_value_is_flagged_as_on_v440(
    value: str,
) -> None:
    result = await detect_penetration_attempt(
        _Request("/probe", {"p": value}, ""), SecurityConfig(enable_redis=False)
    )

    assert result.is_threat is True


@pytest.mark.parametrize("value", BACKUP_TILDE_FORMS_V440)
async def test_a_backup_tilde_form_in_a_body_is_flagged_as_on_v440(value: str) -> None:
    result = await detect_penetration_attempt(
        _Request("/probe", {}, value), SecurityConfig(enable_redis=False)
    )

    assert result.is_threat is True


# v4.4.0's processed_length for the three comment-marker texts of row 6.1271.
PROCESSED_LENGTH_V440 = {
    "--10.0.0.256": 10,
    "a --10.0.0.256 b": 14,
    "/*x*/10.0.0.256": 12,
}


@pytest.mark.parametrize("text", sorted(PROCESSED_LENGTH_V440))
async def test_the_processed_length_drops_comment_markers_as_on_v440(
    manager: SusPatternsManager, text: str
) -> None:
    result = await manager.detect(
        content=text, ip_address=CLIENT, context="request_body"
    )

    assert result["processed_length"] == PROCESSED_LENGTH_V440[text]


# Penetration inputs that v4.4.0 reads as clean (critic attack 5, 39 rows; these five
# and the query and body forms of "100.64.0.1~%23100.64.0.1~" are the named ones).
PERCENT_HASH_VALUES_CLEAN_ON_V440_URL_PATH = [
    "%23a.b.c~",
    "file.txt~%23file.txt~",
    "x%23100.64.0.1~",
    "--\\100.64.0.1~",
]


@pytest.mark.parametrize("value", PERCENT_HASH_VALUES_CLEAN_ON_V440_URL_PATH)
async def test_a_percent_encoded_hash_in_a_url_path_is_not_a_backup_tilde_as_on_v440(
    value: str,
) -> None:
    result = await detect_penetration_attempt(
        _Request("/" + value, {}, ""), SecurityConfig(enable_redis=False)
    )

    assert result.is_threat is False


async def test_a_percent_hash_in_a_query_value_is_not_a_backup_tilde_as_on_v440() -> (
    None
):
    result = await detect_penetration_attempt(
        _Request("/probe", {"p": "100.64.0.1~%23100.64.0.1~"}, ""),
        SecurityConfig(enable_redis=False),
    )

    assert result.is_threat is False


async def test_a_percent_hash_in_a_body_is_not_a_backup_tilde_as_on_v440() -> None:
    result = await detect_penetration_attempt(
        _Request("/probe", {}, "100.64.0.1~%23100.64.0.1~"),
        SecurityConfig(enable_redis=False),
    )

    assert result.is_threat is False


# Backslash values that v4.4.0 reads as clean: a comment marker left inside the value
# (after decoding) breaks it (critic attack 5, the query and body rows).
BACKSLASH_VALUES_WITH_A_MARKER_INSIDE_CLEAN_ON_V440 = [
    "x%23\\100.64.0.1~",
    "x--\\100.64.0.1~",
    "x%2d%2d\\100.64.0.1~",
]


@pytest.mark.parametrize("value", BACKSLASH_VALUES_WITH_A_MARKER_INSIDE_CLEAN_ON_V440)
async def test_a_backslash_value_with_a_marker_inside_is_clean_in_a_query_as_on_v440(
    value: str,
) -> None:
    result = await detect_penetration_attempt(
        _Request("/probe", {"p": value}, ""), SecurityConfig(enable_redis=False)
    )

    assert result.is_threat is False
