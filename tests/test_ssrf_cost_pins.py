"""Deterministic cost pins: opcodes and C calls of one ``detect_penetration_attempt``
on the bodies that made earlier rounds cost more than v4.4.0 (distinct bracketed IPv6
literals, SSRF-dense bodies), at or below the counts v4.4.0 runs them at. The
constants are v4.4.0's, measured the same way (settrace opcodes, setprofile C calls,
one request, garbage collected before and held off during), the lower of Python 3.10
and 3.15; the 100 KB and 200 KB ones also sit under the figures the second critic
recorded (9,737,466 and 488,684 for ``" [2001:db8::{i:x}]"`` at 100 KB; 16,589,369
and 889,340 at 200 KB)."""

import asyncio
import gc
import sys
from collections.abc import Callable
from types import FrameType

import pytest

from guard_core._utils.penetration_detection import detect_penetration_attempt
from guard_core.models import SecurityConfig

V440_COUNTS: dict[tuple[str, int], tuple[int, int]] = {
    ("au_distbr", 25000): (3763671, 178956),
    ("au_distbr", 100000): (9574209, 469220),
    ("au_distbr", 200000): (16489968, 849836),
    ("au_distbr2", 25000): (3840066, 177176),
    ("au_distbr2", 100000): (8771023, 470027),
    ("x_br_mapped", 25000): (3994514, 172423),
    ("x_br_mapped", 100000): (9714762, 485380),
    ("x_bare_br", 25000): (4099896, 172196),
    ("x_bare_br", 100000): (9405466, 469521),
    ("distinct_ipv6", 100000): (8621809, 471144),
    ("dense_ip", 262000): (18430922, 800693),
    ("dense_ipa", 262000): (29628043, 1301750),
    ("dense_map", 262000): (17266763, 874026),
    ("dense_zone", 262000): (41086198, 2304964),
}

_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]


def _distinct(fmt: str, size: int) -> str:
    parts: list[str] = []
    total = index = 0
    while total < size:
        part = fmt.format(i=index)
        parts.append(part)
        total += len(part)
        index += 1
    return "".join(parts)[:size]


def _dense(unit: str) -> Callable[[int], str]:
    return lambda _size: unit * min(20000, 262000 // len(unit))


BODIES: dict[str, Callable[[int], str]] = {
    "au_distbr": lambda n: _distinct(" [2001:db8::{i:x}]", n),
    "au_distbr2": lambda n: _distinct("http://[2001:db8::{i:x}]/ ", n),
    "x_br_mapped": lambda n: _distinct("//[::ffff:{i:x}]", n),
    "x_bare_br": lambda n: _distinct(" [2001:db8:{i:x}::1]", n),
    "distinct_ipv6": lambda n: "".join(
        f"http://[2001:db8::{i:x}]/ " for i in range(n // 20)
    )[:n],
    "dense_ip": _dense(" 10.0.0.1?"),
    "dense_ipa": _dense(" a/10.0.0.1?"),
    "dense_map": _dense(" [::ffff:8.8.8.8]"),
    "dense_zone": _dense(" [fe80::1%25eth0]"),
}


class _Scope:
    pass


class _Request:
    url_path = "/probe"
    url_scheme = "https"
    url_full = "https://t/probe"
    method = "POST"
    client_host = "203.0.113.9"

    def __init__(self, body: bytes) -> None:
        self._scope = _Scope()
        self._body = body
        self.query_params: dict[str, str] = {}
        self.headers = {
            "user-agent": "x/1",
            "content-type": "text/plain",
            "content-length": str(len(body)),
        }

    def url_replace_scheme(self, scheme: str) -> str:
        return self.url_full

    async def body(self) -> bytes:
        return self._body

    state = property(lambda self: self._scope)
    scope = property(lambda self: {})


def _count(body: bytes) -> tuple[int, int]:
    """Opcodes and C calls of one scan of ``body`` (no timing: counts only)."""
    config = SecurityConfig(enable_redis=False)
    asyncio.run(detect_penetration_attempt(_Request(b"warm ../ http://x"), config))
    opcodes = [0]
    calls = [0]

    def trace(frame: FrameType, event: str, arg: object) -> "_Tracer | None":
        frame.f_trace_opcodes = True
        if event == "opcode":
            opcodes[0] += 1
        return trace

    def profile(frame: FrameType, event: str, arg: object) -> None:
        if event == "c_call":
            calls[0] += 1

    loop = asyncio.new_event_loop()
    previous_trace, previous_profile = sys.gettrace(), sys.getprofile()
    gc.collect()
    gc.disable()
    sys.settrace(trace)
    sys.setprofile(profile)
    try:
        loop.run_until_complete(detect_penetration_attempt(_Request(body), config))
    finally:
        sys.settrace(previous_trace)
        sys.setprofile(previous_profile)
        gc.enable()
        loop.close()
    return opcodes[0], calls[0]


@pytest.mark.parametrize("name,size", sorted(V440_COUNTS))
def test_the_scan_costs_at_most_what_v440_costs(name: str, size: int) -> None:
    opcodes, calls = _count(BODIES[name](size).encode())
    v440_opcodes, v440_calls = V440_COUNTS[(name, size)]
    assert opcodes <= v440_opcodes, (name, size, opcodes, v440_opcodes)
    assert calls <= v440_calls, (name, size, calls, v440_calls)


@pytest.mark.parametrize(
    "name", ["au_distbr", "au_distbr2", "x_br_mapped", "x_bare_br"]
)
def test_the_cost_of_distinct_literals_grows_at_most_linearly(name: str) -> None:
    small, _ = _count(BODIES[name](25000).encode())
    large, _ = _count(BODIES[name](100000).encode())
    assert large <= 4.4 * small, (name, small, large)
