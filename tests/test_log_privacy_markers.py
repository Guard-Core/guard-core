"""Drives the engine with unique markers in every query value, header value, body
field and forwarded-for entry, and a NAT64 client, then reads every record the
guard loggers emit: no value marker at the defaults, no full address under
``hash``, only the /24 or /48 under ``truncate``. It names no call site, so a
log line added tomorrow is covered without a change here."""

import logging
from collections import OrderedDict
from urllib.parse import parse_qsl

import pytest

from guard_core._utils import ip_extraction, nat64
from guard_core._utils.app_scope import app_scope_of, in_app_scope
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.models import SecurityConfig
from guard_core.testing import offline_data_settings
from guard_core.utils import extract_client_ip
from tests.conftest import MockGuardRequest
from tests.test_core.conftest import build_route_pipeline

pytestmark = pytest.mark.usefixtures(
    "strict_unscoped_log_helpers", "both_fallback_states"
)

PROXY = "203.0.113.77"
NAT64_CLIENT = "64:ff9b::a00:1"
NAT64_EMBEDDED = "10.0.0.1"
CHAIN_ENTRIES = ("198.51.100.23", "192.0.2.44")
CLIENTS = tuple(f"198.51.100.{n}" for n in range(30, 38))
VALUE_MARKERS = (
    "QVMARK",
    "HVMARK",
    "HVPLAIN-7731",
    "HVUA-MARK",
    "REFMARK",
    "BODYMARK",
    "RATEMARK",
)
SECRET = "marker-secret-for-the-hash-mode"
_LOGGERS = ("guard_core", "pipeline_harness")


def _config(mode: str, **fields: object) -> SecurityConfig:
    privacy: dict[str, object] = {}
    if mode != "default":
        privacy["log_client_ip"] = mode
    if mode == "hash":
        privacy["log_ip_hash_secret"] = SECRET
    return SecurityConfig.model_validate(
        {
            "enable_redis": False,
            **offline_data_settings(),
            "enable_ip_banning": True,
            "auto_ban_threshold": 2,
            "auto_ban_duration": 60,
            "blocked_user_agents": ["badbot"],
            "rate_limit": 2,
            "rate_limit_window": 60,
            "enable_rate_limiting": True,
            "enable_rate_limit_auto_ban": True,
            "ban_on_hostile_signals": True,
            "fail_on_misconfiguration": False,
            **privacy,
            **fields,
        }
    )


class _Request(MockGuardRequest):
    """A request whose path is the path alone and whose query is a parameter dict,
    as a framework gives them; the sync mock keeps the query inside the path."""

    @property
    def url_path(self) -> str:
        return self._path.partition("?")[0]


def _request(
    ip: str, headers: dict[str, str], path: str = "/x", body: bytes = b""
) -> MockGuardRequest:
    return _Request(
        path=path,
        method="POST" if body else "GET",
        headers=headers,
        client_host=ip,
        scheme="https",
        query_params=dict(parse_qsl(path.partition("?")[2])),
        body_content=body,
    )


async def _send(
    pipeline: SecurityCheckPipeline, route_id: str, request: MockGuardRequest
) -> None:
    request.state.guard_route_id = route_id
    await pipeline.execute(request)


_OK = {"User-Agent": "curl/8", "referer": "https://example.com/"}
_ATTACK = "<script>alert({marker})</script>"


async def _engine_paths(config: SecurityConfig) -> None:
    """Detection, threshold ban, user agent, referrer and rate limit, each twice so
    the second request crosses the ban threshold."""
    pipeline, _, route_id = build_route_pipeline(
        config, lambda d: d.require_referrer(["example.com"])
    )
    plain = {"X-Trace": "HVPLAIN-7731"}
    query = "/x?q=" + _ATTACK.format(marker="QVMARK")
    body = b'{"note": "' + _ATTACK.format(marker="BODYMARK").encode() + b'"}'
    requests: list[tuple[str, dict[str, str], str, bytes]] = [
        (CLIENTS[0], {**_OK, **plain}, query, b""),
        (CLIENTS[1], {**_OK, "X-Evil": _ATTACK.format(marker="HVMARK")}, "/x", b""),
        (
            CLIENTS[2],
            {**_OK, **plain, "Content-Type": "application/json"},
            "/x",
            body,
        ),
        (CLIENTS[3], {**_OK, "User-Agent": "badbot HVUA-MARK"}, "/x", b""),
        (
            CLIENTS[4],
            {**_OK, "referer": "https://ref.example.test/?REFMARK=1"},
            "/x",
            b"",
        ),
        (CLIENTS[5], {**_OK, **plain}, "/x?n=RATEMARK", b""),
    ]
    with in_app_scope(app_scope_of(config)):
        for ip, headers, path, content in requests:
            for _ in range(4):
                await _send(pipeline, route_id, _request(ip, headers, path, content))


async def _forwarded_chain_warnings(mode: str) -> None:
    """The chain-too-short, selected-trusted-proxy and over-counted-hops warnings
    of the forwarded-for resolution, and the untrusted-peer spoof warning."""
    cases: list[tuple[dict[str, object], str, str]] = [
        (
            {"trusted_proxies": [PROXY], "trusted_proxy_depth": 3},
            PROXY,
            CHAIN_ENTRIES[0],
        ),
        (
            {"trusted_proxies": [PROXY, CHAIN_ENTRIES[1]], "trusted_proxy_depth": 1},
            PROXY,
            ", ".join(CHAIN_ENTRIES),
        ),
        (
            {"trusted_proxies": [PROXY], "trusted_proxy_depth": 2},
            PROXY,
            ", ".join(("192.0.2.99", *CHAIN_ENTRIES)),
        ),
        (
            {"trusted_proxies": [PROXY], "trusted_proxy_depth": 1},
            CLIENTS[6],
            ", ".join(CHAIN_ENTRIES),
        ),
        ({"trusted_proxies": []}, CLIENTS[7], f"{CHAIN_ENTRIES[0]}, {CLIENTS[7]}"),
    ]
    for fields, peer, chain in cases:
        config = _config(mode, **fields)
        request = _request(peer, {**_OK, "X-Forwarded-For": chain})
        with in_app_scope(app_scope_of(config)):
            await extract_client_ip(request, config)


async def _nat64_client(mode: str) -> None:
    config = _config(mode)
    with in_app_scope(app_scope_of(config)):
        await extract_client_ip(_request(NAT64_CLIENT, dict(_OK)), config)


_ONCE_FLAGS = (
    "_forwarded_header_chain_too_short_warned",
    "_forwarded_header_selected_entry_trusted_proxy_warned",
    "_forwarded_header_depth_overcounts_hops_warned",
    "_forwarded_header_preemption_warned",
)


def _everything_said(records: list[logging.LogRecord]) -> str:
    return "\n".join(
        record.getMessage() + " " + repr(record.__dict__) for record in records
    )


@pytest.fixture
def _warn_again(monkeypatch: pytest.MonkeyPatch) -> None:
    for flag in _ONCE_FLAGS:
        monkeypatch.setattr(ip_extraction, flag, False)
    monkeypatch.setattr(nat64.DEFAULT_NAT64_TABLE.warned, "entries", OrderedDict())
    ip_extraction._canonical_ip_text_and_nat64_warning.cache_clear()


# Positive controls: each case proves the lines it judges were logged, so a line
# held back by a once-a-window table or a level cannot pass the case in silence.
_ENGINE_LINES = (
    "IP banned due to user_agent threshold",
    "IP banned due to referrer threshold",
    "Rate limit exceeded for IP",
    "Potential attack detected",
)
_EXTRACTION_LINES = (
    "A NAT64 address embeds the non-global",
    "The X-Forwarded-For chain has only",
    "that address is itself listed in trusted_proxies",
    "over-counts the real proxy hops",
    "Potential IP spoof attempt",
    "already appears inside its own",
)


async def _record_everything(
    caplog: pytest.LogCaptureFixture, mode: str
) -> tuple[str, str]:
    caplog.clear()
    with caplog.at_level(logging.DEBUG):
        for name in _LOGGERS:
            logging.getLogger(name).setLevel(logging.DEBUG)
        await _engine_paths(_config(mode))
        engine_said = _everything_said(caplog.records)
        caplog.clear()
        await _forwarded_chain_warnings(mode)
        await _nat64_client(mode)
        extraction_said = _everything_said(caplog.records)
    for phrase in _ENGINE_LINES:
        assert phrase in engine_said, f"the engine line was not logged: {phrase}"
    for phrase in _EXTRACTION_LINES:
        assert phrase in extraction_said, f"the warning was not logged: {phrase}"
    return engine_said, extraction_said


async def test_at_the_defaults_no_value_marker_reaches_a_log_record(
    caplog: pytest.LogCaptureFixture, _warn_again: None
) -> None:
    engine_said, extraction_said = await _record_everything(caplog, "default")
    assert "Blocked user agent" in engine_said
    assert "IP banned due to" in engine_said
    said = engine_said + extraction_said
    assert [marker for marker in VALUE_MARKERS if marker in said] == []


@pytest.mark.parametrize("mode", ["truncate", "hash"])
async def test_no_full_client_address_reaches_an_engine_log_record(
    caplog: pytest.LogCaptureFixture, _warn_again: None, mode: str
) -> None:
    engine_said, _ = await _record_everything(caplog, mode)
    assert [marker for marker in VALUE_MARKERS if marker in engine_said] == []
    assert [address for address in CLIENTS if address in engine_said] == []


@pytest.mark.parametrize("mode", ["truncate", "hash"])
async def test_the_forwarded_chain_and_nat64_warnings_follow_the_address_setting(
    caplog: pytest.LogCaptureFixture, _warn_again: None, mode: str
) -> None:
    _, extraction_said = await _record_everything(caplog, mode)
    addresses = (
        *CHAIN_ENTRIES,
        "192.0.2.99",
        NAT64_CLIENT,
        NAT64_EMBEDDED,
        PROXY,
        CLIENTS[6],
        CLIENTS[7],
    )
    assert [address for address in addresses if address in extraction_said] == []
    assert "A NAT64 address embeds the non-global IPv4 address" in extraction_said
    assert "that address is itself listed in trusted_proxies" in extraction_said
    assert "Potential IP spoof attempt" in extraction_said


async def test_truncate_shows_only_the_prefix_of_each_address(
    caplog: pytest.LogCaptureFixture, _warn_again: None
) -> None:
    engine_said, extraction_said = await _record_everything(caplog, "truncate")
    assert "198.51.100.0/24" in engine_said
    assert "192.0.2.0/24" in extraction_said
    assert "10.0.0.0/24" in extraction_said


async def test_with_the_values_switched_on_the_ban_line_shows_them(
    caplog: pytest.LogCaptureFixture, _warn_again: None
) -> None:
    caplog.clear()
    config = _config("default", log_header_values=True, log_query_values=True)
    with caplog.at_level(logging.DEBUG):
        await _engine_paths(config)
    said = _everything_said(caplog.records)
    assert "IP banned due to user_agent threshold" in said
    assert "Blocked user agent: badbot HVUA-MARK (ban duration 60s)" in said
    assert "Invalid referrer: https://ref.example.test/?REFMARK=1" in said


_BAN_UA = (
    "IP banned due to user_agent threshold: 198.51.100.40 - "
    "Blocked user agent: badbot HVUA-MARK (ban duration 60s)"
)
_BAN_REFERRER = (
    "IP banned due to referrer threshold: 198.51.100.41 - "
    "Invalid referrer: https://ref.example.test/?REFMARK=1 (ban duration 60s)"
)


async def _ban_two_clients(
    caplog: pytest.LogCaptureFixture, **fields: object
) -> tuple[list[str], list[dict[str, object]]]:
    """Two requests from each of two clients, the second of each crossing the ban
    threshold: the log lines of the ban and every payload the block hook got."""
    payloads: list[dict[str, object]] = []

    async def on_block(request: object, payload: dict[str, object]) -> None:
        payloads.append(dict(payload))

    config = _config("default", on_block=on_block, **fields)
    pipeline, _, route_id = build_route_pipeline(
        config, lambda d: d.require_referrer(["example.com"])
    )
    caplog.clear()
    with caplog.at_level(logging.WARNING), in_app_scope(app_scope_of(config)):
        for _ in range(2):
            agent = {**_OK, "User-Agent": "badbot HVUA-MARK"}
            await _send(pipeline, route_id, _request("198.51.100.40", agent))
        for _ in range(2):
            referrer = {**_OK, "referer": "https://ref.example.test/?REFMARK=1"}
            await _send(pipeline, route_id, _request("198.51.100.41", referrer))
    lines = [r.getMessage() for r in caplog.records if "IP banned due to" in r.message]
    return lines, payloads


def _ban_payload(check: str, ip: str, reason: str) -> dict[str, object]:
    return {
        "check_name": check,
        "client_ip": ip,
        "method": "GET",
        "passive_mode": False,
        "path": "/x",
        "reason": reason,
        "status_code": 403,
        "trigger_info": "",
    }


@pytest.mark.parametrize("values", [False, True])
async def test_the_block_hook_gets_the_same_payload_whatever_the_log_switches(
    caplog: pytest.LogCaptureFixture, values: bool
) -> None:
    _, payloads = await _ban_two_clients(caplog, log_header_values=values)
    assert [p["reason"] for p in payloads] == [
        "Blocked user agent: badbot HVUA-MARK",
        _BAN_UA,
        "Invalid referrer: https://ref.example.test/?REFMARK=1",
        _BAN_REFERRER,
    ]
    assert payloads[1] == _ban_payload("user_agent", "198.51.100.40", _BAN_UA)
    assert payloads[3] == _ban_payload("referrer", "198.51.100.41", _BAN_REFERRER)


async def test_the_ban_line_at_the_defaults_names_the_header_and_drops_its_value(
    caplog: pytest.LogCaptureFixture,
) -> None:
    lines, _ = await _ban_two_clients(caplog)
    assert len(lines) == 2
    assert (
        "Reason: IP banned due to user_agent threshold: 198.51.100.40 - "
        "Blocked user agent: [value omitted] (ban duration 60s)"
    ) in lines[0]
    assert (
        "Reason: IP banned due to referrer threshold: 198.51.100.41 - "
        "Invalid referrer: [value omitted] (ban duration 60s)"
    ) in lines[1]
    assert "HVUA-MARK" not in "".join(lines)
    assert "REFMARK" not in "".join(lines)


async def test_the_ban_line_with_the_header_values_on_is_the_line_of_v440(
    caplog: pytest.LogCaptureFixture,
) -> None:
    lines, _ = await _ban_two_clients(caplog, log_header_values=True)
    assert f"Reason: {_BAN_UA} - Headers:" in lines[0]
    assert f"Reason: {_BAN_REFERRER} - Headers:" in lines[1]


async def test_the_ban_line_of_the_escalation_path_drops_the_header_value_too(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = _config("default", ban_on_hostile_signals=False)
    pipeline, _, route_id = build_route_pipeline(
        config, lambda d: d.require_referrer(["example.com"])
    )
    attack = "/x?q=" + _ATTACK.format(marker="QVMARK")
    caplog.clear()
    with caplog.at_level(logging.WARNING), in_app_scope(app_scope_of(config)):
        for _ in range(2):
            agent = {**_OK, "User-Agent": "badbot HVUA-MARK"}
            await _send(pipeline, route_id, _request("198.51.100.42", agent, attack))
    said = "\n".join(r.getMessage() for r in caplog.records)
    assert "IP banned due to" in said
    assert "Blocked user agent: [value omitted] (ban duration 60s)" in said
    assert "HVUA-MARK" not in said
