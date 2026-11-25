"""Unit pins for the URL host tokenizer, the host judge and the path-segment
classifier of the design C mechanism."""

import ipaddress
import random
import re

import pytest

from guard_core.sync.handlers import _suspatterns_path_secret as path_secret
from guard_core.sync.handlers import _suspatterns_url_host as url_host
from guard_core.sync.handlers._suspatterns_ldap_ipv4 import (
    _decode_legacy_ipv4_part,
)


@pytest.mark.parametrize(
    "authority,hosts",
    [
        ("example.com", ("example.com",)),
        ("user:pw@example.com:8080", ("example.com",)),
        ("user@@example.com", ("example.com",)),
        ("example.com.:80", ("example.com",)),
        ("example.com..", ("example.com.",)),
        ("[fe80::1%25eth0]:80", ("[fe80::1%eth0]",)),
        ("[unterminated", ("",)),
        ("%31%36%39.254.169.254", ("169.254.169.254",)),
        ("169\u3002254\uff0e169\uff61254", ("169.254.169.254",)),
        ("\uff11\uff16\uff19.254.169.254", ("169.254.169.254",)),
        ("a%3F@[::1]", ("[::1]",)),
        ("#10.0.0.1#", ("10.0.0.1",)),
        ("example.com%2f@evil", ("evil",)),
        ("127.0.0.1%3fx", ("127.0.0.1",)),
        ("host:", ("host",)),
        ("host:abc", ("host:abc",)),
        ("\t0xa9fea9fe", ("0xa9fea9fe", "")),
        ("127.0\n.0.1", ("127.0.0.1", "127.0")),
    ],
)
def test_authority_hosts(authority: str, hosts: tuple[str, ...]) -> None:
    assert url_host.hosts_of_authority(authority) == hosts


@pytest.mark.parametrize(
    "host,internal",
    [
        ("127.0.0.1", True),
        ("127.255.255.255", True),
        ("0.0.0.0", True),
        ("0.1.2.3", True),
        ("10.9.9.9", True),
        ("100.64.0.1", True),
        ("100.127.255.255", True),
        ("100.128.0.1", False),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("172.32.0.1", False),
        ("192.0.0.8", True),
        ("192.0.1.1", False),
        ("192.168.1.1", True),
        ("169.254.169.254", True),
        ("169.254.170.2", True),
        ("100.100.100.200", True),
        ("8.8.8.8", False),
        ("2852039166", True),
        ("0xA9FEA9FE", True),
        ("0251.0376.0251.0376", True),
        ("169.254.43518", True),
        ("0", True),
        ("80", False),
        ("localhost", True),
        ("LocalHost", True),
        ("foo.localhost", True),
        ("localhost.evil.com", False),
        ("metadata", True),
        ("metadata.goog", True),
        ("metadata.google.internal", True),
        ("example.com", False),
        ("[::1]", True),
        ("[::]", True),
        ("[::5]", True),
        ("[fe80::1]", True),
        ("[fe80::1%25eth0]", True),
        ("[fe80::1%eth0]", True),
        ("[fe80::1%25]", False),
        ("[fe80::1%]", False),
        ("[2001:db8::1%eth0]", False),
        ("[fc00::1]", True),
        ("[fd00:ec2::254]", True),
        ("[fec0::1]", True),
        ("[::ffff:127.0.0.1]", True),
        ("[::ffff:a9fe:a9fe]", True),
        ("[::ffff:8.8.8.8]", False),
        ("[::a9fe:a9fe]", True),
        ("[64:ff9b::a9fe:a9fe]", True),
        ("[2001:db8::1]", False),
        ("[ab]", False),
        ("[127.0.0.1]", False),
        ("[64:ff9b::808:808]", False),
        ("[not an address]", False),
    ],
)
def test_judge_table(host: str, internal: bool) -> None:
    assert url_host.host_is_internal(host) is internal


def _stdlib_internal_ipv4(address: ipaddress.IPv4Address) -> bool:
    return any(
        address in ipaddress.ip_network(c) for c in url_host._INTERNAL_IPV4_NETWORKS
    )


def _rfc6052_nat64_readings(packed: bytes) -> list[int]:
    """RFC 6052 section 2.2 read by bytes inside 64:ff9b:1::/48: /48, /56 and /64
    keep their IPv4 around the u octet (byte 8) when the u octet and the suffix
    are zero; /96 is the last four bytes. A reading in 0.0.0.0/8 is no destination."""
    layouts = (
        (packed[6:8] + packed[9:11], packed[8], packed[11:16]),
        (packed[7:8] + packed[9:12], packed[8], packed[12:16]),
        (packed[9:13], packed[8], packed[13:16]),
    )
    readings = [
        int.from_bytes(ipv4, "big")
        for ipv4, u_octet, suffix in layouts
        if u_octet == 0 and not any(suffix)
    ]
    readings.append(int.from_bytes(packed[12:16], "big"))
    return [reading for reading in readings if reading >> 24]


def _embedded_ipv4_of(v6: ipaddress.IPv6Address) -> list[int]:
    value = int(v6)
    found = []
    for prefix in ("::ffff:0:0/96", "::ffff:0:0:0/96", "::/96", "64:ff9b::/96"):
        if v6 in ipaddress.ip_network(prefix):
            found.append(value & 0xFFFFFFFF)
    if v6 in ipaddress.ip_network("64:ff9b:1::/48"):
        found.extend(_rfc6052_nat64_readings(v6.packed))
    if v6 in ipaddress.ip_network("2002::/16"):
        found.append((value >> 80) & 0xFFFFFFFF)
    return found


def _v6_samples(rng: random.Random) -> list[ipaddress.IPv6Address]:
    """Random addresses, and random addresses inside every prefix of the judge's
    table with the IPv4 half biased to the internal blocks."""
    samples = [ipaddress.IPv6Address(rng.getrandbits(128)) for _ in range(1000)]
    for prefix in (
        "::ffff:0:0/96",
        "::ffff:0:0:0/96",
        "::/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "fe80::/10",
        "fec0::/10",
        "fc00::/7",
    ):
        network = ipaddress.ip_network(prefix)
        for _ in range(300):
            free = rng.getrandbits(128 - network.prefixlen)
            samples.append(ipaddress.IPv6Address(int(network.network_address) | free))
    return samples


def test_judge_agrees_with_ipaddress_on_generated_forms() -> None:
    rng = random.Random(861)
    for _ in range(2000):
        address = ipaddress.IPv4Address(rng.getrandbits(32))
        expected = _stdlib_internal_ipv4(address)
        for form in (
            str(address),
            str(int(address)) if int(address) >= 1 << 24 else str(address),
            hex(int(address)),
            f"[::ffff:{address}]",
            f"[::ffff:{int(address) >> 16:x}:{int(address) & 0xFFFF:x}]",
            f"[::{int(address) >> 16:x}:{int(address) & 0xFFFF:x}]",
        ):
            assert url_host.host_is_internal(form) is expected, form
    for v6 in _v6_samples(rng):
        loopback_or_local = any(
            v6 in ipaddress.ip_network(c) for c in url_host._INTERNAL_IPV6_NETWORKS
        )
        embedded = any(
            _stdlib_internal_ipv4(ipaddress.IPv4Address(low))
            for low in _embedded_ipv4_of(v6)
        )
        expected = loopback_or_local or embedded
        assert url_host.host_is_internal(f"[{v6}]") is expected, v6


@pytest.mark.parametrize(
    "path,flagged",
    [
        ("../secret", True),
        ("../a/b/c/d/secret.yml", True),
        ("../a/b/c/d/e/secret", True),
        ("../server.key", True),
        ("..\\id_rsa", True),
        ("../.env", True),
        ("../.pem", False),
        ("../certs/ca.crt", False),
        ("../ssl/server.crt", False),
        ("../private/server.crt", True),
        ("../ssl/private/a/b/c/d/e/f/g/s.crt", True),
        ("../backup/s.cer", True),
        ("../keystore/s.crt", True),
        ("../keys/s.crt", True),
        ("../credentials/s.crt", True),
        ("../private/s.crt.bak", True),
        ("../Private/S.CRT", True),
        ("../secrets/", False),
    ],
)
def test_path_segment_classifier(path: str, flagged: bool) -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    verdicts = [
        path_secret.secret_path_candidate_is_sensitive(found)
        for found in finder.finditer(path)
    ]
    assert any(verdicts) is flagged


def test_finder_rows_are_unique_sources() -> None:
    sources = [
        url_host.URL_HOST_FINDER_RE,
        url_host.URL_HOST_BACKSLASH_FINDER_RE,
        path_secret.SECRET_PATH_FINDER_RE,
    ]
    assert len(set(sources)) == 3
    for source in sources:
        re.compile(source, re.IGNORECASE)


def test_the_path_finder_skips_a_path_without_a_sensitive_name() -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    assert finder.search("../private/" * 100) is None
    assert finder.search("../private/readme.txt") is None
    assert finder.search("../private/s.crt") is not None


@pytest.mark.parametrize(
    "text,flagged",
    [
        ("a//0 b", False),
        ("a//2852039166/x", False),
        ("a%2f%2f0x7f.1/", False),
        ("a//127.0.0.1/x", True),
        ("http://0/", True),
        ("x:\\/\\/0/", True),
        ("ftp:2852039166/", True),
    ],
)
def test_numeric_forms_other_than_a_dotted_quad_need_a_scheme(
    text: str, flagged: bool
) -> None:
    finder = re.compile(url_host.URL_HOST_FINDER_RE, re.IGNORECASE)
    verdicts = [
        url_host.candidate_is_an_internal_url_host(found)
        for found in finder.finditer(text)
    ]
    assert any(verdicts) is flagged


def test_generated_tables_follow_the_pattern_table() -> None:
    """A pattern edit re-keys the generated tables; the generator owns the keys, so
    every built-in row has its key and no key outlives its row."""
    from guard_core._builtin_import_rows import IMPORT_COMPILED_ROWS
    from guard_core.sync.handlers._suspatterns_literal_table import (
        BUILTIN_REQUIRED_LITERALS,
    )
    from guard_core.sync.handlers._suspatterns_literals import source_digest
    from guard_core.sync.handlers._suspatterns_pattern_table import _PATTERN_DEFINITIONS

    sources = {source for source, _contexts, _category in _PATTERN_DEFINITIONS}
    assert set(BUILTIN_REQUIRED_LITERALS) == {source_digest(s) for s in sources}
    assert set(IMPORT_COMPILED_ROWS) <= sources
    assert sum(map(len, IMPORT_COMPILED_ROWS)) <= 4500
    assert {
        url_host.URL_HOST_FINDER_RE,
        url_host.URL_HOST_BACKSLASH_FINDER_RE,
        path_secret.SECRET_PATH_FINDER_RE,
    } <= sources


@pytest.mark.parametrize(
    "text",
    [
        "http:\\/\\/169.254.169.254\\/a",
        '{"u":"http:\\/\\/169.254.169.254\\/a"}',
        '{"u": "http://169.254.169.254/a"}',
    ],
)
def test_a_backslash_escaped_slash_after_the_host_is_a_host_boundary(
    text: str,
) -> None:
    finder = re.compile(url_host.URL_HOST_FINDER_RE, re.IGNORECASE)
    assert any(
        url_host.candidate_is_an_internal_url_host(found)
        for found in finder.finditer(text)
    )


@pytest.mark.parametrize(
    "text,start,host,end",
    [
        ("http://user@127.0.0.1/x", 7, "127.0.0.1", 21),
        ("//a%3F@[::1]:80/", 2, "[::1]", 15),
        ("http://", 7, "", 7),
        ("x//\t127.1/", 3, "", 3),
    ],
)
def test_tokenize_host_reads_the_authority_at_a_position(
    text: str, start: int, host: str, end: int
) -> None:
    assert url_host.tokenize_host(text, start) == (host, end)


@pytest.mark.parametrize(
    "path,flagged",
    [
        ("..%5cprivate%5cs.crt", True),
        ("..%5ccerts%5cs.crt", False),
        ("..%5CPrivate%5Cs.CRT", True),
        ("..%2fprivate%2fs.crt", True),
    ],
)
def test_encoded_steps_and_separators_are_read_as_a_path(
    path: str, flagged: bool
) -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    verdicts = [
        path_secret.secret_path_candidate_is_sensitive(found)
        for found in finder.finditer(path)
    ]
    forward = re.compile(path_secret.ENCODED_BACKSLASH_STEP_FINDER_RE, re.IGNORECASE)
    verdicts += [
        path_secret.encoded_backslash_step_is_sensitive(found)
        for found in forward.finditer(path)
    ]
    assert any(verdicts) is flagged


# Round 4 pins (6.1258): a hex part is 0x or 0X and ASCII hex digits only, with a
# leading zero run accepted the way inet_aton accepts it, and no more than eight
# hex digits after the zeros (a longer run is never a 32-bit address). The old
# decoder ran int(digits, 16) on any text after 0x and raised ValueError out of
# detection on 0xg, 0x_..., 0x+..., 0x-..., an inner underscore and non-ASCII
# digits, and flagged the 0x+ forms v4.4.0 never matched.
ODD_HEX_PARTS = (
    "0xg",
    "0xzz",
    "0x-1",
    "0x+1",
    "0x 1",
    "0x_1",
    "0x1_0",
    "0x",
    "0X",
    "0x0x1",
    "0x.1",
    "0x٧",
    "0x۷",
    "0x７",
    "0x⓪",
    "0x7f.0x0.0x0.0x_1",
    "0x7f_000001",
    "0xａ",
    "0x1²",
    "0xé1",
    "0x%zz",
)


def test_a_hex_part_takes_hex_digits_only() -> None:
    for part in ODD_HEX_PARTS:
        assert _decode_legacy_ipv4_part(part) is None, part


def test_a_hex_part_keeps_v440s_grammar_beyond_the_odd_forms() -> None:
    assert _decode_legacy_ipv4_part("0x7f000001") == 0x7F000001
    assert _decode_legacy_ipv4_part("0X7F000001") == 0x7F000001
    assert _decode_legacy_ipv4_part("0x" + "0" * 50000 + "7f000001") == 0x7F000001
    assert _decode_legacy_ipv4_part("0x00007f000001") == 0x7F000001
    assert _decode_legacy_ipv4_part("0x0") == 0
    assert _decode_legacy_ipv4_part("0x" + "f" * 50000) is None
    assert _decode_legacy_ipv4_part("0x" + "0" * 9 + "f") == 0xF


@pytest.mark.parametrize("host", ODD_HEX_PARTS)
def test_an_odd_hex_authority_never_reaches_int_out_of_detect(host: str) -> None:
    finder = re.compile(url_host.URL_HOST_FINDER_RE, re.IGNORECASE)
    for text in (f"http://{host}/", f"http://u@{host}:80/", f"http://127.{host}/"):
        for found in finder.finditer(text):
            url_host.candidate_is_an_internal_url_host(found)


def test_the_judged_host_of_a_fullwidth_hex_form_stays_flagged() -> None:
    # NFKC runs before the judge (_decoded_once), so ０ｘ７ｆ... keeps v4.4.0's flag.
    assert url_host.hosts_of_authority("0x７f000001") == ("0x7f000001",)


def test_a_bracket_in_the_user_information_does_not_hide_the_host() -> None:
    """Row 6.1233: the validator reads the host after the last ``@``, so a ``[``
    typed into the user information is not the start of an IPv6 literal."""
    assert url_host.hosts_of_authority("user:pa[ss@169.254.169.254") == (
        "169.254.169.254",
    )
    assert url_host._judge_authority("user:pa[ss@169.254.169.254", True) is True
    assert url_host._judge_authority("user:pa[ss@example.com", True) is False
