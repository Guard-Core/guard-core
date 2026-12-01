"""The log helpers outside an app scope: a path that holds no scope (a WebSocket
handshake, a direct call) still follows ``log_client_ip``, because the engine passes
the config where it has one and the helpers fall back on the strictest live config
where it has not."""

import copy
import gc
import logging
from collections import OrderedDict
from collections.abc import Callable, Iterator

import pytest

from guard_core import _parked_records
from guard_core.models import SecurityConfig, SyncSecurityConfig
from guard_core.sync._utils import ip_extraction, nat64
from guard_core.sync._utils import log_privacy as privacy
from guard_core.sync._utils.app_scope import app_scope_of, in_app_scope
from guard_core.sync.testing import offline_data_settings
from guard_core.sync.utils import extract_client_ip
from tests.test_sync.conftest import SyncMockGuardRequest

PROXY = "203.0.113.77"
NAT64_CLIENT = "64:ff9b::a00:1"
CHAIN = ("198.51.100.23", "192.0.2.44")
SECRET = "unscoped-secret-for-the-hash-mode"


def _config(mode: str = "full", **fields: object) -> SyncSecurityConfig:
    extra: dict[str, object] = {"log_client_ip": mode}
    if mode == "hash":
        extra["log_ip_hash_secret"] = SECRET
    return SecurityConfig.model_validate(
        {
            "enable_redis": False,
            **offline_data_settings(),
            "fail_on_misconfiguration": False,
            **extra,
            **fields,
        }
    )


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> Callable[[], int]:
    monkeypatch.setattr(
        _parked_records, "_LIVE_CONFIGS", _parked_records._WeakIdentityIndex()
    )
    monkeypatch.setattr(
        _parked_records, "_PRIVATE_MODE_CONFIGS", _parked_records._WeakIdentityIndex()
    )
    return _parked_records.live_config_count


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_dropped_config_leaves_the_registry_without_a_pass_of_the_collector(
    registry: Callable[[], int],
) -> None:
    kept = [_config() for _ in range(3)]
    gc.collect()
    before = _parked_records.live_config_count()
    for _ in range(10000):
        SyncSecurityConfig(enable_redis=False)
    gc.collect()

    assert _parked_records.live_config_count() == before == len(kept) == registry()


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_copy_of_a_config_is_registered_too(
    registry: Callable[[], int],
) -> None:
    original = _config("truncate")
    clones = [
        original.model_copy(),
        copy.copy(original),
        copy.deepcopy(original),
        original.model_copy(update={"rate_limit": 7}),
    ]

    assert registry() == 1 + len(clones)


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_an_unscoped_helper_follows_a_mode_assigned_after_construction(
    registry: Callable[[], int],
) -> None:
    config = _config()
    assert privacy.log_ip("203.0.113.9") == "203.0.113.9"

    config.log_client_ip = "truncate"
    assert privacy.log_ip("203.0.113.9") == "203.0.113.0/24"
    assert privacy.log_ip_text("from 203.0.113.9 now") == "from 203.0.113.0/24 now"

    config.log_ip_hash_secret = SECRET
    config.log_client_ip = "hash"
    assert privacy.log_ip("203.0.113.9").startswith("ip-")


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_the_strictest_live_config_wins_hash_over_truncate_over_full(
    registry: Callable[[], int],
) -> None:
    live = [_config("full"), _config("truncate")]
    assert privacy.log_ip("203.0.113.9") == "203.0.113.0/24"

    live.append(_config("hash"))
    shown = privacy.log_ip("203.0.113.9")
    assert shown.startswith("ip-")
    assert shown == privacy.log_ip("203.0.113.9", live[2])
    assert registry() == len(live)


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_an_unscoped_value_is_shown_only_when_every_live_config_shows_it(
    registry: Callable[[], int],
) -> None:
    live = [_config(log_header_values=True, log_query_values=True)]
    assert privacy.log_header_value("secret") == "secret"
    assert privacy.log_request_url("http://t/p?q=1") == "http://t/p?q=1"

    live.append(_config())
    assert privacy.log_header_value("secret") == privacy.VALUE_OMITTED
    assert privacy.log_request_url("http://t/p?q=1") == "http://t/p?q"
    assert registry() == len(live)


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_with_no_live_config_the_defaults_apply(
    registry: Callable[[], int],
) -> None:
    assert privacy.log_ip("203.0.113.9") == "203.0.113.9"
    assert privacy.log_header_value("v") == privacy.VALUE_OMITTED


@pytest.mark.usefixtures("strict_unscoped_log_helpers")
def test_under_the_test_switch_a_helper_with_neither_config_nor_scope_raises(
    registry: Callable[[], int],
) -> None:
    config = _config("truncate")

    with pytest.raises(AssertionError, match="neither a config nor an app scope"):
        privacy.log_ip("203.0.113.9")
    assert privacy.log_ip("203.0.113.9", config) == "203.0.113.0/24"
    with in_app_scope(app_scope_of(config)):
        assert privacy.log_ip("203.0.113.9") == "203.0.113.0/24"


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_scoped_call_never_reaches_the_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    config = _config("truncate")

    def refuse() -> object:
        raise AssertionError("the fallback was read for a scoped call")

    monkeypatch.setattr(privacy, "_unscoped_privacy", refuse)
    with in_app_scope(app_scope_of(config)):
        assert privacy.log_ip("203.0.113.9") == "203.0.113.0/24"
        assert privacy.log_header_value("v") == privacy.VALUE_OMITTED
    assert privacy.log_ip("203.0.113.9", config) == "203.0.113.0/24"


_Case = tuple[str, dict[str, object], str, str, str]
_CASES: list[_Case] = [
    ("nat64", {}, NAT64_CLIENT, "", "A NAT64 address embeds the non-global"),
    (
        "chain too short",
        {"trusted_proxies": [PROXY], "trusted_proxy_depth": 3},
        PROXY,
        CHAIN[0],
        "The X-Forwarded-For chain has only",
    ),
    (
        "selected entry",
        {"trusted_proxies": [PROXY, CHAIN[1]], "trusted_proxy_depth": 1},
        PROXY,
        ", ".join(CHAIN),
        "that address is itself listed in trusted_proxies",
    ),
    (
        "over-counted hops",
        {"trusted_proxies": [PROXY], "trusted_proxy_depth": 2},
        PROXY,
        ", ".join(("192.0.2.99", *CHAIN)),
        "over-counts the real proxy hops",
    ),
    (
        "spoof attempt",
        {"trusted_proxies": [PROXY], "trusted_proxy_depth": 1},
        "198.51.100.36",
        ", ".join(CHAIN),
        "Potential IP spoof attempt",
    ),
    (
        "preempted",
        {"trusted_proxies": []},
        "198.51.100.37",
        f"{CHAIN[0]}, 198.51.100.37",
        "already appears inside its own",
    ),
]
_ADDRESSES = (
    *CHAIN,
    "192.0.2.99",
    "10.0.0.1",
    NAT64_CLIENT,
    PROXY,
    "198.51.100.36",
    "198.51.100.37",
)


@pytest.fixture
def warn_again(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for flag in (
        "_forwarded_header_chain_too_short_warned",
        "_forwarded_header_selected_entry_trusted_proxy_warned",
        "_forwarded_header_depth_overcounts_hops_warned",
        "_forwarded_header_preemption_warned",
    ):
        monkeypatch.setattr(ip_extraction, flag, False)
    monkeypatch.setattr(nat64.DEFAULT_NAT64_TABLE.warned, "entries", OrderedDict())
    ip_extraction._canonical_ip_text_and_nat64_warning.cache_clear()
    yield


@pytest.mark.usefixtures(
    "warn_again", "strict_unscoped_log_helpers", "both_fallback_states"
)
@pytest.mark.parametrize("mode", ["truncate", "hash"])
@pytest.mark.parametrize(("name", "fields", "peer", "chain", "phrase"), _CASES)
def test_the_extraction_warnings_follow_the_setting_with_no_app_scope(
    caplog: pytest.LogCaptureFixture,
    mode: str,
    name: str,
    fields: dict[str, object],
    peer: str,
    chain: str,
    phrase: str,
) -> None:
    config = _config(mode, **fields)
    headers = {"User-Agent": "x"}
    if chain:
        headers["X-Forwarded-For"] = chain
    request = SyncMockGuardRequest(path="/x", headers=headers, client_host=peer)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        extract_client_ip(request, config)
    said = "\n".join(r.getMessage() + " " + repr(r.__dict__) for r in caplog.records)

    assert phrase in said, f"{name}: the warning itself was not logged"
    assert [a for a in _ADDRESSES if a in said] == []


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_copy_that_updates_the_mode_and_a_mode_set_back_are_followed(
    registry: Callable[[], int],
) -> None:
    original = _config()
    copied = original.model_copy(update={"log_client_ip": "truncate"})
    assert privacy.log_ip("203.0.113.9") == "203.0.113.0/24"

    copied.log_client_ip = "full"
    assert privacy.log_ip("203.0.113.9") == "203.0.113.9"
    assert registry() == 2


# ---- config reaches the helpers that can reach one -------------------------------


class _Patterns:
    """A patterns manager as the scan holds it: it knows its app's config."""

    def __init__(self, config: SyncSecurityConfig) -> None:
        self._config = config

    def _scan_config(self) -> SyncSecurityConfig:
        return self._config


_CLIENT = "203.0.113.9"


def _said(caplog: pytest.LogCaptureFixture) -> str:
    return "\n".join(r.getMessage() + " " + repr(r.__dict__) for r in caplog.records)


@pytest.mark.usefixtures("strict_unscoped_log_helpers", "both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_the_scan_warnings_follow_the_setting_through_the_patterns_manager(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    from guard_core.sync._utils import detection_scan

    patterns = _Patterns(_config(mode))
    detection_scan._json_depth_warned.set(False)
    detection_scan._scanned_value_count.set(0)
    detection_scan._scan_value_cap.set(0)
    detection_scan._scan_char_cap.set(1)
    detection_scan._scanned_char_count.set(5)
    detection_scan._scan_char_cap_warned.set(False)
    detection_scan._scan_time_cap_warned.set(False)
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        detection_scan._warn_json_depth_cap_reached_once(_CLIENT, patterns)
        assert detection_scan._scan_value_budget_exhausted(_CLIENT, patterns)
        assert detection_scan._scan_char_budget_exhausted(_CLIENT, 9, patterns)
        detection_scan._warn_scan_time_cap_reached_once(_CLIENT, patterns)
        detection_scan._log_detected_component(
            "<script>", "query param 'q'", _CLIENT, "WARNING", "xss", patterns
        )
    said = _said(caplog)

    for phrase in (
        "detection_max_json_depth",
        "detection_max_scan_values",
        "detection_max_scan_chars",
        "detection_max_scan_seconds",
        "Potential attack detected",
    ):
        assert phrase in said, f"the line was not logged: {phrase}"
    assert _CLIENT not in said


@pytest.mark.usefixtures("strict_unscoped_log_helpers", "both_fallback_states")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_log_activity_follows_the_config_it_is_given_with_no_scope(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    from guard_core.sync.utils import log_activity

    config = _config(mode)
    request = SyncMockGuardRequest(
        path="/x", headers={"User-Agent": "x"}, client_host=_CLIENT
    )
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        log_activity(
            request,
            logging.getLogger("guard_core"),
            log_type="suspicious",
            reason=f"Rate limit exceeded for IP: {_CLIENT}",
            config=config,
        )
    said = _said(caplog)

    assert "Suspicious activity detected from" in said
    assert _CLIENT not in said


@pytest.mark.usefixtures(
    "warn_again", "strict_unscoped_log_helpers", "both_fallback_states"
)
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_the_nat64_warning_from_a_trusted_proxy_check_follows_the_config(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    config = _config(mode, trusted_proxies=[PROXY])
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        ip_extraction._is_trusted_proxy(
            NAT64_CLIENT, [PROXY], nat64.DEFAULT_NAT64_TABLE, config
        )
        ip_extraction._canonicalize_ip(NAT64_CLIENT, nat64.DEFAULT_NAT64_TABLE, config)
    said = _said(caplog)

    assert "A NAT64 address embeds the non-global" in said
    assert "10.0.0.1" not in said


@pytest.mark.usefixtures("warn_again", "strict_unscoped_log_helpers")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_log_activity_canonicalizes_the_address_with_the_config_it_is_given(
    caplog: pytest.LogCaptureFixture, mode: str
) -> None:
    from guard_core.sync.utils import log_activity

    request = SyncMockGuardRequest(
        path="/x", headers={"User-Agent": "x"}, client_host=NAT64_CLIENT
    )
    caplog.clear()
    with caplog.at_level(logging.WARNING):
        log_activity(
            request,
            logging.getLogger("guard_core"),
            log_type="request",
            config=_config(mode),
        )
    said = _said(caplog)

    assert "A NAT64 address embeds the non-global" in said
    assert [a for a in ("10.0.0.1", NAT64_CLIENT) if a in said] == []


@pytest.mark.usefixtures("warn_again", "strict_unscoped_log_helpers")
@pytest.mark.parametrize("mode", ["truncate", "hash"])
def test_a_scan_without_a_config_canonicalizes_with_its_patterns_managers_config(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    from guard_core.sync._utils.penetration_detection import detect_penetration_attempt
    from guard_core.sync.handlers.suspatterns_handler import sus_patterns_handler

    monkeypatch.setitem(
        vars(sus_patterns_handler), "_scan_config", lambda: _config(mode)
    )
    request = SyncMockGuardRequest(
        path="/x", headers={"User-Agent": "x"}, client_host=NAT64_CLIENT
    )
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        detect_penetration_attempt(request, None)
    said = _said(caplog)

    assert "A NAT64 address embeds the non-global" in said
    assert [a for a in ("10.0.0.1", NAT64_CLIENT) if a in said] == []
