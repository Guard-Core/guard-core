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
from collections.abc import Mapping
from ipaddress import IPv4Network, ip_address, ip_network
from typing import NamedTuple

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


class LogPrivacy(NamedTuple):
    client_ip: str = "full"
    ip_hash_key: bytes = b""
    query_values: bool = False
    header_values: bool = False
    matched_values: bool = False


DEFAULT_LOG_PRIVACY = LogPrivacy()


def _ambient_config() -> object | None:
    scope = _current_app_scope.get()
    if scope is not None:
        return scope.config
    scan = _scan_config_scope.get()
    return None if scan is None else scan.config


def _policy_of(config: object) -> LogPrivacy:
    mode = getattr(config, "log_client_ip", "full")
    secret = getattr(config, "log_ip_hash_secret", None)
    key = secret.encode() if isinstance(secret, str) else b""
    if mode == "hash" and not key:
        mode = "truncate"
    return LogPrivacy(
        mode if mode in _IP_MODES else "full",
        key,
        getattr(config, "log_query_values", False) is True,
        getattr(config, "log_header_values", False) is True,
        getattr(config, "log_matched_values", False) is True,
    )


def log_privacy_of(config: object | None = None) -> LogPrivacy:
    if config is None:
        config = _ambient_config()
    return DEFAULT_LOG_PRIVACY if config is None else _policy_of(config)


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
    privacy = log_privacy_of(config)
    if privacy.client_ip == "full" or ip == _UNKNOWN_IDENTITY:
        return ip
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
    if log_privacy_of(config).client_ip == "full":
        return text
    return _ADDRESS_TOKEN.sub(lambda token: _shown_address_token(token, config), text)


def log_request_url(url: str, config: object | None = None) -> str:
    """The URL with its query parameter names and no values, unless
    ``log_query_values`` is on."""
    if log_privacy_of(config).query_values:
        return url
    path, separator, query = url.partition("?")
    if not separator:
        return url
    names = (pair.partition("=")[0] for pair in query.split("&") if pair)
    return f"{path}?{'&'.join(names)}"


def log_headers(headers: Mapping[str, object], config: object | None = None) -> object:
    """The header dict, or its sorted names unless ``log_header_values`` is on. An
    empty dict has nothing to hide and shows as it is."""
    if not headers or log_privacy_of(config).header_values:
        return headers
    return sorted(headers)


def log_header_value(value: str, config: object | None = None) -> str:
    """One header value, or a placeholder unless ``log_header_values`` is on."""
    return value if log_privacy_of(config).header_values else VALUE_OMITTED


def log_match(
    shown: str, category: str | None = None, config: object | None = None
) -> str:
    """The matched value as shown, or a placeholder naming the category unless
    ``log_matched_values`` is on."""
    if log_privacy_of(config).matched_values:
        return shown
    return f"[value omitted: {category}]" if category else VALUE_OMITTED
