"""Deterministic cost pins for the newline and CRLF bodies of row 6.1262.

Opcodes and C calls of one ``detect_penetration_attempt`` on a 100 KB body of newlines
(no ``c`` and no ``-c`` anywhere, so no row of the newline family can match), at or
below the counts v4.4.0 runs them at. The constants are v4.4.0's, measured the same way
as in test_ssrf_cost_pins.py (main thread, one warm scan, settrace opcodes, setprofile C
calls, garbage collection held off)."""

import asyncio
import gc
import sys
from collections.abc import Callable
from types import FrameType

import pytest

from guard_core._utils.penetration_detection import detect_penetration_attempt
from guard_core.models import SecurityConfig

V440_COUNTS: dict[str, tuple[int, int]] = {
    "crlf_http": (2003754, 57080),
    "crlf_only": (2002186, 56994),
    "tab_crlf": (2025230, 57954),
    "nl_only": (2002458, 57005),
}

_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]

BODIES: dict[str, bytes] = {
    "crlf_http": ("\r\n" * (100 * 1024 // 2 - 4) + "http:").encode(),
    "crlf_only": ("\r\n" * (100 * 1024 // 2)).encode(),
    "tab_crlf": (("\r\n" * (100 * 1024))[: 100 * 1024] + "//").encode(),
    "nl_only": ("\n" * (100 * 1024)).encode(),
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


@pytest.mark.parametrize("name", sorted(V440_COUNTS))
def test_the_newline_body_costs_at_most_what_v440_costs(name: str) -> None:
    opcodes, calls = _count(BODIES[name])
    v440_opcodes, v440_calls = V440_COUNTS[name]
    assert opcodes <= v440_opcodes, (name, opcodes, v440_opcodes)
    assert calls <= v440_calls, (name, calls, v440_calls)
