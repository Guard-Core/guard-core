"""The IPv6 literal judge: a strict grammar first, then ``inet_pton``, then one prefix
table whose embedded IPv4 goes to the IPv4 table. The grammar refuses what some libc
accepts, so a verdict never depends on the platform."""

import ipaddress
import random
import socket

import pytest

from guard_core.sync.handlers import _suspatterns_url_host as url_host

ARCHIFY_LIBC_DEPENDENT = [
    "::ffff:010.0.0.1",
    "::ffff:1.2.3.04",
    "::ffff:0169.254.169.254",
    "12345::1",
]


@pytest.mark.parametrize("literal", ARCHIFY_LIBC_DEPENDENT)
def test_the_grammar_refuses_a_libc_dependent_form_before_inet_pton(
    monkeypatch: pytest.MonkeyPatch, literal: str
) -> None:
    def refused(*_: object) -> bytes:
        raise AssertionError("inet_pton reached")

    monkeypatch.setattr(url_host, "inet_pton", refused)
    assert url_host._ipv6_literal_is_internal(literal) is False
    assert url_host.host_is_internal(f"[{literal}]") is False


@pytest.mark.parametrize(
    "literal,internal",
    [
        ("fe80::1%25eth0", True),
        ("fe80::1%eth0", True),
        ("fe80::1%2525eth0", True),
        ("fe80::1%25", False),
        ("fe80::1%", False),
        ("2001:db8::1%25eth0", False),
        ("2002:a9fe:a9fe::", True),
        ("2002:0808:0808::", False),
        ("64:ff9b:1::a9fe:a9fe", True),
        ("64:ff9b:1::808:808", False),
        ("64:ff9b:1:808:8:800:808:808", False),
        ("64:ff9b:1:a9fe:a9:fe00::", True),
        ("64:ff9b::a9fe:a9fe", True),
        ("64:ff9b::808:808", False),
        ("::ffff:0:a9fe:a9fe", True),
        ("::ffff:0:808:808", False),
        ("::ffff:a9fe:a9fe", True),
        ("::FFFF:A9FE:A9FE", True),
        ("0:0:0:0:0:ffff:a9fe:a9fe", True),
        ("0:0:0:0:ffff:0:a9fe:a9fe", True),
        ("::ffff:169.254.169.254", True),
        ("::ffff:8.8.8.8", False),
        ("::a9fe:a9fe", True),
        ("::", True),
        ("::5", True),
        ("::1", True),
        ("fd00:ec2::254", True),
        ("fec0::1", True),
        ("2001:db8::1", False),
        ("1::2::3", False),
        (":::", False),
        ("1:2:3:4:5:6:7:8:9", False),
        ("1:2:3:4:5:6:1.2.3.4", False),
    ],
)
def test_the_judge_table(literal: str, internal: bool) -> None:
    assert url_host._ipv6_literal_is_internal(literal) is internal


def test_a_double_encoded_zone_id_is_one_decode_away_from_a_zone_id() -> None:
    assert url_host.hosts_of_authority("[fe80::1%2525eth0]") == ("[fe80::1%25eth0]",)
    assert url_host.host_is_internal("[fe80::1%25eth0]") is True


def test_the_grammar_agrees_with_ipaddress_on_generated_forms() -> None:
    rng = random.Random(861)
    for _ in range(4000):
        groups = [f"{rng.getrandbits(16):x}" for _ in range(rng.randint(0, 8))]
        text = ":".join(groups)
        if rng.random() < 0.5:
            text = text.replace(":", "::", 1) if len(groups) > 1 else "::" + text
        if rng.random() < 0.2:
            text += ":" + ".".join(str(rng.randint(0, 255)) for _ in range(4))
        try:
            ipaddress.IPv6Address(text)
            expected = True
        except ValueError:
            expected = False
        assert (url_host._IPV6_GRAMMAR_RE.fullmatch(text) is not None) is expected, text


def test_the_judge_has_no_cache_to_hit() -> None:
    assert not hasattr(url_host._ipv6_literal_is_internal, "cache_info")


def test_inet_pton_agrees_with_the_grammar_on_what_it_is_given() -> None:
    for text in ("::ffff:a9fe:a9fe", "2002:a9fe:a9fe::", "64:ff9b:1::a9fe:a9fe"):
        assert (
            socket.inet_pton(socket.AF_INET6, text)
            == ipaddress.IPv6Address(text).packed
        )


# Round 4 pins (6.1261): inside 64:ff9b:1::/48 every RFC 6052 length of 48, 56, 64
# and 96 is tried; a reading is kept only when its u octet (address bits 64-71) and
# its suffix bits are zero, and a NAT64 reading in 0.0.0.0/8 is no destination. The
# well known 64:ff9b::/96 keeps its single /96 reading and IPv4 mapped keeps 0/8.
def test_the_rfc6052_readings() -> None:
    def value(text: str) -> int:
        return int.from_bytes(socket.inet_pton(socket.AF_INET6, text), "big")

    # All three layouts of 64:ff9b:1:a9fe:00a9:fe00:: have a zero u octet and a
    # zero suffix: /48 (a9fe, a9fe), /56 (fe, a9fe00) and /64 (a9fe0000).
    assert url_host._rfc6052_readings(value("64:ff9b:1:a9fe:00a9:fe00::")) == [
        0xA9FEA9FE,
        0xFEA9FE00,
        0xA9FE0000,
    ]
    # A /48 reading with a nonzero suffix is dropped; the /96 reading survives.
    assert url_host._rfc6052_readings(value("64:ff9b:1:a00::808:808")) == [0x08080808]
    # All three layouts of 64:ff9b:1:808:8:800:: are public.
    assert url_host._rfc6052_readings(value("64:ff9b:1:808:8:800::")) == [
        0x08080808,
        0x08080800,
        0x08080000,
    ]
    # The /64 layout reads 127.0.0.1 from bytes 9-12 (zero u octet, zero suffix);
    # the /96 reading of bytes 12-15 is 1.0.0.0.
    assert url_host._rfc6052_readings(value("64:ff9b:1:0:7f:0:100:0")) == [
        0x7F000001,
        0x01000000,
    ]
    assert url_host._ipv6_literal_is_internal("64:ff9b:1:0:7f:0:100:0")
    # A u octet that is not zero keeps none of the /48, /56 and /64 readings.
    assert url_host._rfc6052_readings(value("64:ff9b:1:a9fe:11a9:fe00::")) == []
    # The /96 reading of 0.0.0.0 is not a destination and none is kept.
    assert url_host._rfc6052_readings(value("64:ff9b:1::")) == []


def test_the_nat64_local_use_literals() -> None:
    assert url_host._ipv6_literal_is_internal("64:ff9b:1::7f00:1")
    assert url_host._ipv6_literal_is_internal("64:ff9b:1:a9fe:00a9:fe00::")
    assert url_host._ipv6_literal_is_internal("64:ff9b::7f00:1")
    assert not url_host._ipv6_literal_is_internal("64:ff9b:1::808:808")
    assert not url_host._ipv6_literal_is_internal("64:ff9b:1::100:0")
    assert url_host._ipv6_literal_is_internal("::ffff:0.0.0.0")
