"""The privacy settings of guard's request logs: what each log line shows of the
client address, the query values, the header values and the matched value."""

import gc
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from types import ModuleType

import pytest
from pydantic import ValidationError

from guard_core._utils import ip_extraction
from guard_core._utils.access_control import _log_country_check_result
from guard_core._utils.app_scope import app_scope_of, in_app_scope
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings
from guard_core.utils import detect_penetration_attempt, log_activity
from tests.conftest import MockGuardRequest

_CLIENT = "203.0.113.77"
_QUERY = "/checkpoint?name=alice&q=%3Cscript%3Ealert(1)%3C/script%3E"
_HEADERS = {
    "host": "app.example.test",
    "x-trace": "visitor-note-7731",
    "x-evil": "<script>alert(2)</script>",
}


def _config(**fields: object) -> SecurityConfig:
    return SecurityConfig.model_validate(
        {"enable_redis": False, **offline_data_settings(), **fields}
    )


def _privacy() -> ModuleType:
    from guard_core._utils import log_privacy

    return log_privacy


@contextmanager
def _in_scope(config: SecurityConfig) -> Iterator[None]:
    with in_app_scope(app_scope_of(config)):
        yield


def _request(client_host: str = _CLIENT, path: str = _QUERY) -> MockGuardRequest:
    return MockGuardRequest(
        path=path, headers=dict(_HEADERS), client_host=client_host, scheme="http"
    )


async def _suspicious_line(
    config: SecurityConfig,
    caplog: pytest.LogCaptureFixture,
    reason: str = f"Rate limit exceeded for IP: {_CLIENT} (3 requests in 60s window)",
    client_host: str = _CLIENT,
) -> str:
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"), _in_scope(config):
        await log_activity(
            _request(client_host),
            logging.getLogger("guard_core"),
            log_type="suspicious",
            reason=reason,
        )
    (line,) = [r.getMessage() for r in caplog.records]
    return line


async def _detection_line(
    config: SecurityConfig, caplog: pytest.LogCaptureFixture
) -> str:
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        result = await detect_penetration_attempt(_request(), config)
    assert result.is_threat is True
    (line,) = [
        r.getMessage()
        for r in caplog.records
        if r.getMessage().startswith("Potential attack detected")
    ]
    return line


async def test_the_defaults_minimise_the_detail_and_keep_the_address(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _config()
    line = await _suspicious_line(config, caplog)
    assert f"Suspicious activity detected from {_CLIENT}: GET " in line
    assert "http://test/checkpoint?name&q " in line
    assert "alice" not in line
    assert "alert(1)" not in line
    assert "Headers: ['host', 'x-evil', 'x-trace']" in line
    for value in ("visitor-note-7731", "alert(2)", "app.example.test"):
        assert value not in line
    assert f"Rate limit exceeded for IP: {_CLIENT}" in line


async def test_the_defaults_replace_the_matched_value_by_category_and_field(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _detection_line(_config(), caplog)
    assert line == (
        f"Potential attack detected from {_CLIENT}: [value omitted: xss]"
        " - Suspicious pattern in query param 'q'"
    )


async def test_with_everything_switched_back_the_lines_hold_the_content_of_v440(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _config(
        log_query_values=True, log_header_values=True, log_matched_values=True
    )
    line = await _suspicious_line(config, caplog)
    assert line == (
        f"Suspicious activity detected from {_CLIENT}: GET "
        "http://test/checkpoint?name=alice&q=%3Cscript%3Ealert(1)%3C/script%3E"
        " - Reason: Rate limit exceeded for IP: "
        f"{_CLIENT} (3 requests in 60s window) - Headers: {_HEADERS}"
    )
    assert "alice" in line
    assert "alert(2)" in line
    assert "visitor-note-7731" in line
    assert (
        await _detection_line(config, caplog)
        == f"Potential attack detected from {_CLIENT}: <script>alert(1)</script>"
        " - Suspicious pattern in query param 'q'"
    )


async def test_the_query_switch_restores_only_the_query_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _suspicious_line(_config(log_query_values=True), caplog)
    assert "alice" in line
    assert "visitor-note-7731" not in line


async def test_the_header_switch_restores_only_the_header_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _suspicious_line(_config(log_header_values=True), caplog)
    assert "visitor-note-7731" in line
    assert "alice" not in line


async def test_the_matched_value_switch_is_its_own(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _detection_line(_config(log_matched_values=True), caplog)
    assert "<script>alert(1)</script>" in line


async def test_truncate_shows_the_network_everywhere_in_the_line(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _suspicious_line(_config(log_client_ip="truncate"), caplog)
    assert line.startswith("Suspicious activity detected from 203.0.113.0/24: GET ")
    assert "Rate limit exceeded for IP: 203.0.113.0/24 (3 requests" in line
    assert _CLIENT not in line
    detection = await _detection_line(_config(log_client_ip="truncate"), caplog)
    assert detection.startswith("Potential attack detected from 203.0.113.0/24: ")


async def test_truncate_shows_an_ipv6_client_as_its_48_bit_network(
    caplog: pytest.LogCaptureFixture,
) -> None:
    line = await _suspicious_line(
        _config(log_client_ip="truncate"),
        caplog,
        reason="Rate limit exceeded for IP: 2001:db8:1:2:3:4:5:6 (3 requests)",
        client_host="2001:db8:1:2:3:4:5:6",
    )
    assert "from 2001:db8:1::/48: GET" in line
    assert "IP: 2001:db8:1::/48 (3 requests)" in line
    assert "2001:db8:1:2:3:4:5:6" not in line


def test_the_ipv6_address_of_the_design_truncates_to_its_48_bit_network() -> None:
    assert (
        _privacy().log_ip("2001:db8:1:2:3:4:5:6", _config(log_client_ip="truncate"))
        == "2001:db8:1::/48"
    )


async def test_hash_is_stable_keyed_and_never_the_address(
    caplog: pytest.LogCaptureFixture,
) -> None:
    keyed = _config(log_client_ip="hash", log_ip_hash_secret="deployment-secret-one")
    other = _config(log_client_ip="hash", log_ip_hash_secret="deployment-secret-two")
    first = await _suspicious_line(keyed, caplog)
    again = await _suspicious_line(keyed, caplog)
    elsewhere = await _suspicious_line(other, caplog)
    shown = first.split(" from ")[1].split(":")[0]
    assert shown.startswith("ip-") and len(shown) == len("ip-") + 16
    assert again == first
    assert shown not in elsewhere
    assert f"IP: {shown} (3 requests" in first
    for line in (first, again, elsewhere):
        assert _CLIENT not in line


def test_hash_agrees_across_spellings_of_one_address() -> None:
    config = _config(log_client_ip="hash", log_ip_hash_secret="deployment-secret-one")
    assert _privacy().log_ip(_CLIENT, config) == _privacy().log_ip(
        f"::ffff:{_CLIENT}", config
    )
    assert _privacy().log_ip(_CLIENT, config) != _privacy().log_ip(
        "203.0.113.78", config
    )


def test_hash_without_a_secret_is_refused_at_construction_and_on_assignment() -> None:
    with pytest.raises(ValidationError, match="log_ip_hash_secret"):
        _config(log_client_ip="hash")
    config = _config()
    with pytest.raises(ValueError, match="log_ip_hash_secret"):
        config.log_client_ip = "hash"
    config.log_ip_hash_secret = "deployment-secret-one"
    config.log_client_ip = "hash"
    assert _privacy().log_ip(_CLIENT, config).startswith("ip-")


def test_the_secret_is_not_printed_with_the_config() -> None:
    config = _config(log_client_ip="hash", log_ip_hash_secret="deployment-secret-one")
    assert "deployment-secret-one" not in repr(config)


def test_the_defaults_of_the_five_settings() -> None:
    config = _config()
    assert config.log_client_ip == "full"
    assert config.log_ip_hash_secret is None
    assert config.log_query_values is False
    assert config.log_header_values is False
    assert config.log_matched_values is False


def test_a_setting_outside_its_values_is_refused() -> None:
    with pytest.raises(ValidationError):
        SecurityConfig.model_validate({"log_client_ip": "mask", "enable_redis": False})


async def test_the_block_hook_still_receives_the_unchanged_reason(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen: list[str] = []

    def on_block(request: object, info: dict[str, object]) -> None:
        seen.append(str(info["reason"]))

    config = _config(log_client_ip="truncate")
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"), _in_scope(config):
        await log_activity(
            _request(),
            logging.getLogger("guard_core"),
            log_type="suspicious",
            reason=f"Banned IP attempted access: {_CLIENT}",
            passive_mode=True,
            on_block=on_block,
            check_name="ip_security",
        )
    assert seen == [f"Banned IP attempted access: {_CLIENT}"]
    assert _CLIENT not in caplog.text


async def test_log_reason_changes_the_log_line_and_never_the_hook_reason(
    caplog: pytest.LogCaptureFixture,
) -> None:
    seen: list[str] = []

    def on_block(request: object, info: dict[str, object]) -> None:
        seen.append(str(info["reason"]))

    shown = _privacy().log_header_value("sqlmap/1.7")
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        await log_activity(
            _request(),
            logging.getLogger("guard_core"),
            log_type="suspicious",
            reason="Blocked user agent: sqlmap/1.7",
            log_reason=f"Blocked user agent: {shown}",
            passive_mode=True,
            on_block=on_block,
            check_name="user_agent",
        )
    assert seen == ["Blocked user agent: sqlmap/1.7"]
    assert "Blocked user agent: [value omitted]" in caplog.text
    assert "sqlmap" not in caplog.text


def test_a_direct_site_shows_the_address_the_way_the_config_says(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _config(blocked_countries=["ZZ"], log_client_ip="truncate")
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        _log_country_check_result(_CLIENT, "ZZ", "blocked", config)
    assert "IP from blocked country 203.0.113.0/24 - ZZ - " in caplog.text
    assert _CLIENT not in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        _log_country_check_result(
            _CLIENT, "ZZ", "blocked", _config(blocked_countries=["ZZ"])
        )
    assert f"IP from blocked country {_CLIENT} - ZZ - " in caplog.text


def test_a_direct_site_without_a_config_in_hand_reads_the_scope_in_force(
    caplog: pytest.LogCaptureFixture,
) -> None:
    from guard_core._utils.body_reader import _warn_body_inspect_bytes_cap_reached

    with caplog.at_level(logging.WARNING, logger="guard_core"):
        with _in_scope(_config(log_client_ip="truncate")):
            _warn_body_inspect_bytes_cap_reached(10, _CLIENT, None)
    assert "for client 203.0.113.0/24;" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        _warn_body_inspect_bytes_cap_reached(10, _CLIENT, None)
    assert f"for client {_CLIENT};" in caplog.text


class _MockedConfig:
    log_client_ip = object()
    log_query_values = object()
    log_header_values = object()
    log_matched_values = object()


def test_a_config_stand_in_never_switches_a_detail_back_on() -> None:
    privacy = _privacy().log_privacy_of(_MockedConfig())
    assert privacy == _privacy().DEFAULT_LOG_PRIVACY


def test_helpers_without_a_config_or_scope_use_the_defaults() -> None:
    assert _privacy().log_ip(_CLIENT) == _CLIENT
    assert _privacy().log_request_url("http://h/p?a=1&b=2") == "http://h/p?a&b"
    assert _privacy().log_request_url("http://h/p") == "http://h/p"
    assert _privacy().log_headers({"b": "1", "a": "2"}, dict) == ["a", "b"]
    assert _privacy().log_headers({}, dict) == {}
    assert _privacy().log_header_value("v") == "[value omitted]"
    assert _privacy().log_match(lambda: "<x>", "xss") == "[value omitted: xss]"
    assert _privacy().log_match(lambda: "<x>") == "[value omitted]"


def test_the_address_helper_handles_networks_mapped_and_unparsed_values() -> None:
    config = _config(log_client_ip="truncate")
    assert _privacy().log_ip("10.0.0.0/8", config) == "10.0.0.0/8"
    assert _privacy().log_ip("198.51.100.200/32", config) == "198.51.100.0/24"
    assert _privacy().log_ip(f"::ffff:{_CLIENT}", config) == "203.0.113.0/24"
    assert _privacy().log_ip("fe80::1%eth0", config) == "fe80::/48"
    assert _privacy().log_ip("garbage", config) == "[unparsed address]"
    assert _privacy().log_ip(ip_extraction.UNKNOWN_CLIENT_IDENTITY, config) == "unknown"


def test_the_unknown_identity_constant_matches_the_one_the_helper_keeps() -> None:
    assert _privacy()._UNKNOWN_IDENTITY == ip_extraction.UNKNOWN_CLIENT_IDENTITY


def test_free_text_shows_every_address_it_names_and_nothing_else() -> None:
    config = _config(log_client_ip="truncate")
    text = (
        "seen 203.0.113.77:5000, 2001:db8:1:2:3:4:5:6 and [2001:db8::9]:80 "
        "at 12:30:45 build 1.2.3 version 10.0.0.256"
    )
    assert _privacy().log_ip_text(text, config) == (
        "seen 203.0.113.0/24:5000, 2001:db8:1::/48 and [2001:db8::/48]:80 "
        "at 12:30:45 build 1.2.3 version 10.0.0.256"
    )
    # with no config in hand and none alive, the text is shown as it is; with a
    # truncate config alive, the unscoped fallback would truncate it (see
    # test_log_privacy_unscoped.py)
    del config
    gc.collect()
    assert _privacy().log_ip_text(text) == text


def test_a_query_string_keeps_its_parameter_names_only() -> None:
    from guard_core._utils.request_logging import _redact_sensitive_query_params

    url = "http://h/p?token=abc&flag&q=a=b&&z="
    assert _privacy().log_request_url(url) == "http://h/p?token&flag&q&z"
    shown = _privacy().log_request_url(
        _redact_sensitive_query_params(url, None, None, None)
    )
    assert "abc" not in shown


class _PairHeaders:
    """Iterates (name, value) pairs, as Werkzeug's EnvironHeaders does."""

    def __init__(self) -> None:
        self._items = {"X-B": "2", "X-A": "1"}

    def keys(self) -> list[str]:
        return list(self._items)

    def __iter__(self) -> Iterator[tuple[str, str]]:
        return iter(self._items.items())


def _redaction_must_not_run() -> dict[str, str]:
    raise AssertionError("the values are redacted although they are not shown")


def test_the_header_names_come_from_keys_and_the_values_are_never_redacted() -> None:
    shown = _privacy().log_headers(_PairHeaders(), _redaction_must_not_run)
    assert shown == ["X-A", "X-B"]
