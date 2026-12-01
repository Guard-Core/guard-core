"""What a guard log line may show of a client address, a request line, the headers
and a matched value, one helper per kind.

The settings are ``log_client_ip`` (``full``, ``truncate`` or ``hash``),
``log_query_values``, ``log_header_values`` and ``log_matched_values``. A helper
reads them from the config it is given, else from the app scope or scan scope in
force, else from the defaults: the client address in full, no query values, no
header values and no matched-value echo. Only log text goes through these
helpers: events sent to an agent are never changed by them.
"""

import hashlib
import hmac
import re
from collections.abc import Callable, Iterable, Mapping
from ipaddress import IPv4Network, ip_address, ip_network
from typing import NamedTuple, Protocol

from guard_core import _parked_records
from guard_core.sync._utils.app_scope import _current_app_scope
from guard_core.sync._utils.scan_config_scope import _scan_config_scope

# Equal to ip_extraction.UNKNOWN_CLIENT_IDENTITY, which this module cannot import
# (ip_extraction logs through it); a test pins the two together.
_UNKNOWN_IDENTITY = "unknown"
_IP_MODES = frozenset({"full", "truncate", "hash"})
_TRUNCATED_PREFIX = {4: 24, 6: 48}
_HASH_HEX_LENGTH = 16
UNPARSED_ADDRESS = "[unparsed address]"
VALUE_OMITTED = "[value omitted]"


class _HeaderNames(Protocol):
    def keys(self) -> Iterable[str]: ...


class LogPrivacy(NamedTuple):
    client_ip: str = "full"
    ip_hash_key: bytes = b""
    query_values: bool = False
    header_values: bool = False
    matched_values: bool = False


DEFAULT_LOG_PRIVACY = LogPrivacy()


_MODE_RANK = {"full": 0, "truncate": 1, "hash": 2}


def _ambient_config() -> object | None:
    scope = _current_app_scope.get()
    if scope is not None:
        return scope.config
    scan = _scan_config_scope.get()
    return None if scan is None else scan.config


def _refuse_an_unscoped_call() -> None:
    if _parked_records._unscoped_helpers_raise:
        raise AssertionError(
            "a log helper ran with neither a config nor an app scope in reach"
        )


def _strictest_live_mode() -> str:
    """The most private ``log_client_ip`` among the live configs, read now: none of
    them asks for more than ``full`` is one empty-dict test."""
    if _parked_records._unscoped_helpers_raise:
        _refuse_an_unscoped_call()
    mode = "full"
    for reference in tuple(_parked_records._PRIVATE_MODE_CONFIGS.values()):
        found = getattr(reference(), "log_client_ip", "full")
        if found == "hash":
            return "hash"
        if found == "truncate":
            mode = "truncate"
    return mode


def _every_live_config_shows(name: str) -> bool:
    _refuse_an_unscoped_call()
    configs = list(_parked_records._LIVE_CONFIGS.values())
    return bool(configs) and all(getattr(c, name, False) is True for c in configs)


def _unscoped_privacy() -> LogPrivacy:
    """What a call with neither a config nor an app scope may show: the strictest
    of the live configs' settings, read now (an assignment after construction
    counts), the most private address mode first (hash, then truncate, then full)
    and a value only when every live config shows it. No live config: the
    defaults. A test-only switch makes such a call an AssertionError."""
    _refuse_an_unscoped_call()
    policies = [_policy_of(config) for config in _parked_records.live_configs()]
    if not policies:
        return DEFAULT_LOG_PRIVACY
    strictest = max(policies, key=lambda p: _MODE_RANK[p.client_ip])
    return LogPrivacy(
        strictest.client_ip,
        strictest.ip_hash_key,
        all(p.query_values for p in policies),
        all(p.header_values for p in policies),
        all(p.matched_values for p in policies),
    )


def _flag(config: object | None, name: str) -> bool:
    """One of the three ``*_values`` switches; a value that is not ``True`` (a
    stand-in config, a missing config) never switches a detail back on."""
    if isinstance(config, LogPrivacy):
        return getattr(config, name.removeprefix("log_")) is True
    if config is None:
        config = _ambient_config()
        if config is None:
            return _every_live_config_shows(name)
    return getattr(config, name, False) is True


def _address_mode(config: object | None) -> str:
    """``log_client_ip`` of the config in hand or in force; with neither, the
    strictest of the live configs. The only read the common case (an address shown
    in full) pays for."""
    if isinstance(config, LogPrivacy):
        return config.client_ip
    if config is None:
        config = _ambient_config()
        if config is None:
            return _strictest_live_mode()
    mode = getattr(config, "log_client_ip", "full")
    return mode if mode in _IP_MODES else "full"


def _policy_of(config: object) -> LogPrivacy:
    mode = _address_mode(config)
    secret = getattr(config, "log_ip_hash_secret", None)
    key = secret.encode() if isinstance(secret, str) else b""
    return LogPrivacy(
        "truncate" if mode == "hash" and not key else mode,
        key,
        _flag(config, "log_query_values"),
        _flag(config, "log_header_values"),
        _flag(config, "log_matched_values"),
    )


def log_privacy_of(config: object | None = None) -> LogPrivacy:
    """The settings of ``config``, of the scope in force when there is none, or
    ``config`` itself when it already is a ``LogPrivacy``."""
    if isinstance(config, LogPrivacy):
        return config
    if config is None:
        config = _ambient_config()
    return _unscoped_privacy() if config is None else _policy_of(config)


def _truncated(text: str) -> str:
    try:
        network = ip_network(text.partition("%")[0], strict=False)
    except ValueError:
        return UNPARSED_ADDRESS
    mapped = getattr(network.network_address, "ipv4_mapped", None)
    if mapped is not None and network.prefixlen == network.max_prefixlen:
        network = IPv4Network(mapped)
    prefix = _TRUNCATED_PREFIX[network.version]
    if network.prefixlen <= prefix:
        return str(network)
    return str(network.supernet(new_prefix=prefix))


def _hashed(text: str, key: bytes) -> str:
    try:
        network = ip_network(text.partition("%")[0], strict=False)
        address = network.network_address
        if network.prefixlen == network.max_prefixlen:
            text = str(getattr(address, "ipv4_mapped", None) or address)
        else:
            text = str(network)
    except ValueError:
        pass
    digest = hmac.new(key, text.encode(), hashlib.sha256).hexdigest()
    return f"ip-{digest[:_HASH_HEX_LENGTH]}"


def log_ip(ip: str, config: object | None = None) -> str:
    if _address_mode(config) == "full" or ip == _UNKNOWN_IDENTITY:
        return ip
    privacy = log_privacy_of(config)
    text = str(ip)
    if privacy.client_ip == "hash":
        return _hashed(text, privacy.ip_hash_key)
    return _truncated(text)


_ADDRESS_TOKEN = re.compile(
    r"(?<![\w.:])(?:\d{1,3}(?:\.\d{1,3}){3}(?!\w|\.\d)"
    r"|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:]))"
)


def _shown_address_token(token: re.Match[str], config: object | None) -> str:
    try:
        ip_address(token.group().partition("%")[0])
    except ValueError:
        return token.group()
    return log_ip(token.group(), config)


def log_ip_text(text: str, config: object | None = None) -> str:
    """Free text (a reason, a trigger) with every address it names shown the way
    ``log_ip`` shows one. Unchanged text under ``log_client_ip='full'``."""
    if _address_mode(config) == "full":
        return text
    return _ADDRESS_TOKEN.sub(lambda token: _shown_address_token(token, config), text)


def log_request_url(url: str, config: object | None = None) -> str:
    """The URL with its query parameter names and no values, unless
    ``log_query_values`` is on."""
    if _flag(config, "log_query_values"):
        return url
    path, separator, query = url.partition("?")
    if not separator:
        return url
    names = (pair.partition("=")[0] for pair in query.split("&") if pair)
    return f"{path}?{'&'.join(names)}"


def log_headers(
    headers: _HeaderNames,
    redacted: Callable[[], Mapping[str, str]],
    config: object | None = None,
) -> object:
    """The header dict as ``redacted`` shows it, or the sorted names unless
    ``log_header_values`` is on (``redacted`` then does not run). An empty set of
    headers has nothing to hide and shows as ``redacted`` shows it."""
    if _flag(config, "log_header_values"):
        return redacted()
    return sorted(headers.keys()) or redacted()


def log_header_value(value: str, config: object | None = None) -> str:
    """One header value, or a placeholder unless ``log_header_values`` is on."""
    return value if _flag(config, "log_header_values") else VALUE_OMITTED


def log_match(
    shown: Callable[[], str], category: str | None = None, config: object | None = None
) -> str:
    """The matched value as ``shown`` renders it (only when ``log_matched_values``
    is on), or a placeholder naming the category."""
    if _flag(config, "log_matched_values"):
        return shown()
    return f"[value omitted: {category}]" if category else VALUE_OMITTED
