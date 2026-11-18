"""URL host finder, tokenizer and judge for the internal-host SSRF row.

The row regex only finds candidates (a URL separator, a special scheme, or a word
boundary before something that looks like an address). Every verdict lives here:
``tokenize_host`` reads the authority that follows a candidate once, inside a window
of ``_MAX_AUTHORITY`` characters, and ``host_is_internal`` judges the host against one
explicit table that is the same in every port (never a stdlib ``is_private``). No
function searches the text before a candidate, so the cost is linear in the body.
"""

import re
import unicodedata
from functools import lru_cache
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from urllib.parse import unquote

from guard_core.sync._utils.ip_extraction import _canonicalize_ip
from guard_core.sync._utils.whitelist_match import unwrap_ipv4_mapped_network
from guard_core.sync.handlers._suspatterns_ldap_ipv4 import _decode_legacy_ipv4_host

_MAX_AUTHORITY = 2048
_JUDGED_LITERALS = 4096
_BARE_LOOKAHEAD = 256

URL_HOST_FINDER_RE = (
    r"(?:https?|wss?|ftp):[/\\\t\r\n]*"
    r"|:?\\?/\\?/|%2f%2f"
    r"|(?:^|[\s/])(?=\d{1,3}(?:\.\d{1,3}){3}|[\[][0-9a-f.:%]*:|localhost"
    r"|metadata\.go)"
)

# The processed views drop backslashes, so a backslash after a special scheme
# after a special scheme is only visible on the raw view, so it gets its own row.
URL_HOST_BACKSLASH_FINDER_RE = r"(?:https?|wss?|ftp):[\t\r\n]*\\[/\\\t\r\n]*"

_AUTHORITY_END_RE = re.compile(r"[\s/\\?#\"'<>]|%2f|%5c|%3f|%23", re.IGNORECASE)
_BARE_HOST_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}|\[[^\]\s/]{1,64}\]|localhost|metadata\.google\.internal"
    r"|metadata\.goog)(?::\d{1,5})?\.?(?=\s|/|\Z)",
    re.IGNORECASE,
)
_DOTTED_QUAD_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
_DROP_TAB_CR_LF = str.maketrans("", "", "\t\r\n")
_DOT_LOOKALIKES = str.maketrans({"。": ".", "｡": ".", "．": "."})

_INTERNAL_IPV4_NETWORKS = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.168.0.0/16",
)
_INTERNAL_IPV6_NETWORKS = ("::1/128", "fc00::/7", "fe80::/10", "fec0::/10")
_INTERNAL_NAMES = frozenset(
    {
        "localhost",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_IPV4_COMPATIBLE_NETWORK = IPv6Network("::/96")
_NAT64_WELL_KNOWN_NETWORK = IPv6Network("64:ff9b::/96")
_LOW_32_BITS = 0xFFFFFFFF


def _cidr_as_value_and_mask(cidr: str, bits: int) -> tuple[int, int]:
    address, _, length = cidr.partition("/")
    mask = ((1 << int(length)) - 1) << (bits - int(length))
    return int(ip_address(address)) & mask, mask


_IPV4_BLOCKS = tuple(_cidr_as_value_and_mask(c, 32) for c in _INTERNAL_IPV4_NETWORKS)
_IPV6_BLOCKS = tuple(_cidr_as_value_and_mask(c, 128) for c in _INTERNAL_IPV6_NETWORKS)


def ipv4_value_is_internal(value: int) -> bool:
    return any(value & mask == network for network, mask in _IPV4_BLOCKS)


def _ipv6_literal_has_empty_zone(inner: str) -> bool:
    _, percent, zone = inner.partition("%")
    return bool(percent) and not zone.removeprefix("25")


@lru_cache(maxsize=_JUDGED_LITERALS)
def _ipv6_literal_is_internal(inner: str) -> bool:
    if _ipv6_literal_has_empty_zone(inner):
        return False
    text = inner.replace("%25", "%")
    try:
        parsed = ip_address(text.partition("%")[0])
    except ValueError:
        return False
    if not isinstance(parsed, IPv6Address):
        return False
    mapped = unwrap_ipv4_mapped_network(IPv6Network(parsed))
    if isinstance(mapped, IPv4Network):
        return ipv4_value_is_internal(int(mapped.network_address))
    address = ip_address(_canonicalize_ip(text))
    if isinstance(address, IPv4Address):
        return ipv4_value_is_internal(int(address))
    if address in _IPV4_COMPATIBLE_NETWORK or address in _NAT64_WELL_KNOWN_NETWORK:
        return ipv4_value_is_internal(int(address) & _LOW_32_BITS)
    return any(int(address) & mask == network for network, mask in _IPV6_BLOCKS)


def host_is_internal(host: str, legacy_numeric: bool = True) -> bool:
    """Judge one host. A numeric form other than a plain dotted quad (decimal,
    hex, octal, short, ``0``) counts only when ``legacy_numeric`` is set: a bare
    ``//`` followed by a lone ``0`` is as likely binary noise as an address."""
    if host.startswith("["):
        return _ipv6_literal_is_internal(host[1:-1])
    lowered = host.lower()
    if lowered in _INTERNAL_NAMES or lowered.endswith(".localhost"):
        return True
    if not legacy_numeric and _DOTTED_QUAD_RE.fullmatch(lowered) is None:
        return False
    value = _decode_legacy_ipv4_host(lowered)
    return value is not None and ipv4_value_is_internal(value)


def _host_without_userinfo_and_port(authority: str) -> str:
    host = authority[authority.rfind("@") + 1 :]
    if "%" in host:
        host = unquote(host)
    if not host.isascii():
        host = unicodedata.normalize("NFKC", host).translate(_DOT_LOOKALIKES)
    if host.startswith("["):
        return host[: host.find("]") + 1] if "]" in host else ""
    name, colon, port = host.rpartition(":")
    return (name if colon and (port.isdigit() or not port) else host).rstrip(".")


def tokenize_host(text: str, start: int) -> tuple[str, int]:
    """The host of the authority that begins at ``start`` and the end of that
    authority, reading at most ``_MAX_AUTHORITY`` characters."""
    window = text[start : start + _MAX_AUTHORITY].translate(_DROP_TAB_CR_LF)
    end = _AUTHORITY_END_RE.search(window)
    authority = window[: end.start()] if end else window
    return _host_without_userinfo_and_port(authority), start + len(authority)


def candidate_is_an_internal_url_host(match: re.Match[str]) -> bool:
    """True when the host after this finder match is internal. A match of one
    character or none is a word boundary (prose or a whole value), which keeps the
    strict v4.4.0 shapes; a longer match is a URL separator or special scheme, and
    only one that comes with a scheme (a colon) accepts the non-dotted numeric
    forms."""
    start = match.end()
    if len(match.group()) < 2:
        found = _BARE_HOST_RE.match(match.string, start, start + _BARE_LOOKAHEAD)
        return found is not None and host_is_internal(found.group(1))
    has_scheme = ":" in match.group()
    return host_is_internal(tokenize_host(match.string, start)[0], has_scheme)
