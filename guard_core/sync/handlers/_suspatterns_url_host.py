"""URL host finder, tokenizer and judge for the internal-host SSRF row.

The row regex only finds candidates and consumes the authority of a separator, so no
position is visited twice. Every verdict lives here: ``hosts_of_authority`` reads the
hosts an authority names, and ``host_is_internal`` judges a host against one explicit
table that is the same in every port (never a stdlib ``is_private``). No function
reads the text outside the match, so the cost is linear in the body.
"""

import re
import unicodedata
from functools import lru_cache
from ipaddress import ip_address
from socket import AF_INET6, inet_pton
from urllib.parse import unquote

from guard_core.sync.handlers._suspatterns_ldap_ipv4 import _decode_legacy_ipv4_host

_JUDGED_AUTHORITIES = 4096
_CACHED_AUTHORITY_CHARS = 128
_BARE_LOOKAHEAD = 256

# An authority is everything up to a space, a slash or a quote; a query or fragment
# mark inside it may belong to the user information, so the judge cuts the host at
# it. The finder consumes the authority, so a later candidate inside it is not visited
# again and the scan stays linear however long the user information is padded. It
# is never empty (a separator with nothing after it is not a candidate) and its first
# character is not tab, CR, LF or a slash, which keeps it apart from the separator
# run.
_AUTHORITY = r"([^ \f\v/\\\"'<>\t\r\n][^ \f\v/\\\"'<>]*)"

URL_HOST_FINDER_RE = (
    r"(?:(?:https?|wss?|ftp):[/\\\t\r\n]*|:?\\?/\\?/|%2f%2f)"
    + _AUTHORITY
    + r"|(?:^|[\s/#])(?=\d{1,3}(?:\.\d{1,3}){3}|[\[][0-9a-f.:%]*:|localhost"
    r"|metadata\.go)"
)

# The processed views drop backslashes and turn tab, CR, LF and their escapes into
# other characters, so a separator written with one of them is only visible on the raw
# view: its own row, the main row's cue plus the escaped tab, LF and CR.
URL_HOST_BACKSLASH_FINDER_RE = (
    r"(?:https?|wss?|ftp):(?:[/\\\t\r\n]|%0[9ad])*" + _AUTHORITY
)

_BARE_HOST_RE = re.compile(
    r"(\d{1,3}(?:\.\d{1,3}){3}|\[[^\]\s/]{1,64}\]|localhost|metadata\.google\.internal"
    r"|metadata\.goog)(?::\d{1,5})?\.?(?=\s|/|#|%23|\Z)",
    re.IGNORECASE,
)
_AUTHORITY_RE = re.compile(_AUTHORITY)
_HOST_END_RE = re.compile(r"[/\\?#]")
_TAB_CR_LF_RE = re.compile(r"[\t\r\n]")
_DOTTED_QUAD_RE = re.compile(r"\d{1,3}(?:\.\d{1,3}){3}")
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
_LOW_32_BITS = 0xFFFFFFFF


def _cidr_as_value_and_mask(cidr: str, bits: int) -> tuple[int, int]:
    address, _, length = cidr.partition("/")
    mask = ((1 << int(length)) - 1) << (bits - int(length))
    return int(ip_address(address)) & mask, mask


_IPV4_BLOCKS = tuple(_cidr_as_value_and_mask(c, 32) for c in _INTERNAL_IPV4_NETWORKS)
_IPV6_BLOCKS = tuple(_cidr_as_value_and_mask(c, 128) for c in _INTERNAL_IPV6_NETWORKS)


def ipv4_value_is_internal(value: int) -> bool:
    return any(value & mask == network for network, mask in _IPV4_BLOCKS)


def _ipv6_grammar() -> re.Pattern[str]:
    """The strict textual form of an IPv6 address (RFC 4291 section 2.2, the
    written-out form in the spec): one to four hex digits per group, an embedded
    IPv4 quad of 0 to 255 without a leading zero as the last piece, at most one
    ``::`` standing for at least one group. Nothing here depends on the platform's
    ``inet_pton``, which accepts a leading zero in a quad on some libc."""
    group = "[0-9a-f]{1,4}"
    octet = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])"
    quad = rf"{octet}(?:\.{octet}){{3}}"
    forms = [
        rf"(?:{group}:){{6}}(?:{group}:{group}|{quad})",
        rf"(?:{group}:){{7}}{group}",
    ]
    for before in range(8):
        head = rf"{group}(?::{group}){{{before - 1}}}" if before else ""
        tail = rf"(?:{group}(?::{group}){{0,{6 - before}}})?" if before < 7 else ""
        forms.append(f"{head}::{tail}")
        if before < 6:
            forms.append(rf"{head}::(?:{group}:){{0,{5 - before}}}{quad}")
    return re.compile("|".join(forms), re.IGNORECASE)


_IPV6_GRAMMAR_RE = _ipv6_grammar()
_IPV6_TEXT_MAX = 45
_IPV6_PREFIX_EMBEDDINGS = (
    # (prefix value, prefix length, shift of the embedded IPv4): RFC 4291 mapped
    # and compatible, RFC 2765 translated, RFC 6052 well known, RFC 8215 local use
    # and RFC 3056 6to4.
    (0xFFFF << 32, 96, 0),
    (0xFFFF << 48, 96, 0),
    (0, 96, 0),
    (0x0064FF9B << 96, 96, 0),
    (0x2002 << 112, 16, 80),
)
_NAT64_LOCAL_USE_PREFIX = 0x0064FF9B0001


def _zone_stripped(inner: str) -> str:
    """The literal without its RFC 6874 zone id, in both spellings (``%25eth0`` and
    ``%eth0``); an empty zone is not a literal, so it returns ``""``."""
    text, percent, zone = inner.partition("%")
    return "" if percent and not zone.removeprefix("25") else text


def _rfc6052_readings(value: int) -> list[int]:
    """Every RFC 6052 section 2.2 reading inside 64:ff9b:1::/48. The /48, /56 and
    /64 layouts straddle the u octet (address bits 64-71, integer bits 56-63) and
    keep only a zero u octet and zero suffix bits above their IPv4; /96 reads the
    low 32 bits with no u octet. A reading in 0.0.0.0/8 is never a destination."""
    readings = (
        # (IPv4 bits of the layout, mask of the suffix bits that must be zero)
        ((((value >> 64) & 0xFFFF) << 16) | ((value >> 40) & 0xFFFF), (1 << 40) - 1),
        ((((value >> 64) & 0xFF) << 24) | ((value >> 32) & 0xFFFFFF), _LOW_32_BITS),
        # /64: the u octet is address bits 64-71 and the IPv4 follows it (72-103).
        ((value >> 24) & _LOW_32_BITS, (1 << 24) - 1),
    )
    u_octet = (value >> 56) & 0xFF
    kept = [
        reading for reading, suffix in readings if u_octet == 0 and not value & suffix
    ]
    kept.append(value & _LOW_32_BITS)
    return [reading for reading in kept if reading >> 24]


def _embedded_ipv4_values(value: int) -> list[int]:
    found = [
        (value >> shift) & _LOW_32_BITS
        for network, length, shift in _IPV6_PREFIX_EMBEDDINGS
        if value >> (128 - length) == network >> (128 - length)
    ]
    if value >> 80 == _NAT64_LOCAL_USE_PREFIX:
        found.extend(_rfc6052_readings(value))
    return found


def _ipv6_literal_is_internal(inner: str) -> bool:
    text = _zone_stripped(inner)
    if len(text) > _IPV6_TEXT_MAX or _IPV6_GRAMMAR_RE.fullmatch(text) is None:
        return False
    value = int.from_bytes(inet_pton(AF_INET6, text), "big")
    if any(map(ipv4_value_is_internal, _embedded_ipv4_values(value))):
        return True
    return any(value & mask == network for network, mask in _IPV6_BLOCKS)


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


def _decoded_once(text: str) -> str:
    if "%" in text:
        text = unquote(text)
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text).translate(_DOT_LOOKALIKES)
    return text


def _bracketed_host(host: str) -> str:
    closed = host.find("]") + 1
    port = host[closed:]
    return host[:closed] if closed and (not port or port[0] == ":") else ""


def _named_host(host: str) -> str:
    name, colon, port = host.rpartition(":")
    return (name if colon and (port.isdigit() or not port) else host).removesuffix(".")


def _host_of(text: str) -> str:
    """The host in the text after the user information: percent-decoded once,
    NFKC, cut at a path or query character, without its port and one trailing dot."""
    text = _decoded_once(text).lstrip("#")
    ended = _HOST_END_RE.search(text)
    host = text[: ended.start()] if ended else text
    return _bracketed_host(host) if host.startswith("[") else _named_host(host)


def hosts_of_authority(authority: str) -> tuple[str, ...]:
    """The hosts an authority can name: tab, CR and LF are removed by URL parsers and
    cut a host in some readers, so both readings are judged."""
    host_and_port = authority[authority.rfind("@") + 1 :]
    whole = _host_of(_TAB_CR_LF_RE.sub("", host_and_port))
    first = _host_of(_TAB_CR_LF_RE.split(host_and_port, 1)[0])
    return (whole,) if first == whole else (whole, first)


def tokenize_host(text: str, start: int) -> tuple[str, int]:
    """The host of the authority that begins at ``start`` and the end of that
    authority; the same reading the finder gives a separator candidate."""
    authority = _AUTHORITY_RE.match(text, start)
    if authority is None:
        return "", start
    return hosts_of_authority(authority.group())[0], authority.end()


def _judge_authority(authority: str, legacy_numeric: bool) -> bool:
    return any(
        host_is_internal(host, legacy_numeric) for host in hosts_of_authority(authority)
    )


_authority_is_internal = lru_cache(maxsize=_JUDGED_AUTHORITIES)(_judge_authority)


def candidate_is_an_internal_url_host(match: re.Match[str]) -> bool:
    """True when the host after this finder match is internal. A match without an
    authority group is a word boundary (prose or a whole value) and keeps the strict
    v4.4.0 shapes; a separator or special scheme carries its authority, and only one
    that comes with a scheme (a colon) accepts the non-dotted numeric forms."""
    authority = match.group(1) if match.re.groups else None
    if authority is None:
        start = match.end()
        found = _BARE_HOST_RE.match(match.string, start, start + _BARE_LOOKAHEAD)
        return found is not None and host_is_internal(found.group(1))
    has_scheme = ":" in match.group()[: match.start(1) - match.start()]
    if len(authority) > _CACHED_AUTHORITY_CHARS:
        return _judge_authority(authority, has_scheme)
    return _authority_is_internal(authority, has_scheme)
