import json
import re

from tests.live_smoke.driver import (
    ScenarioContext,
    run_in_app_container,
    send_slow_body,
)
from tests.live_smoke.registry import scenario

EXCLUDED_HEADERS = ["x-real-ip", "x-forwarded-for"]

COMPILER_TIMEOUT_CONFIG = {"excluded_detection_headers": EXCLUDED_HEADERS}

_COMPILER_TIMEOUT_PROBE = """
import asyncio
import logging
import time

logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")

from guard_core.handlers.suspatterns_handler import sus_patterns_handler


class _SmokeConfig:
    detection_compiler_timeout = 0.1


class _BurningPattern:
    pattern = "smoke-burning-pattern-probe"

    def search(self, content, pos=0):
        end = time.thread_time() + 0.3
        while time.thread_time() < end:
            pass
        return None


class _WaitingPattern:
    pattern = "smoke-waiting-pattern-probe"

    def search(self, content, pos=0):
        time.sleep(0.5)
        return None


sus_patterns_handler._config = _SmokeConfig()


async def main():
    patterns = (("burning", _BurningPattern()), ("waiting", _WaitingPattern()))
    for label, pattern in patterns:
        start = time.monotonic()
        match, timed_out = await sus_patterns_handler._check_pattern_with_timeout(
            pattern, "irrelevant", "203.0.113.9", start
        )
        elapsed = time.monotonic() - start
        print(f"SMOKE_COMPILER_TIMEOUT_PROBE {label} match={match} "
              f"timed_out={timed_out} elapsed={elapsed:.3f}", flush=True)


asyncio.run(main())
"""


@scenario(covers={"detection_compiler_timeout"}, config=COMPILER_TIMEOUT_CONFIG)
def detection_compiler_timeout_cuts_off_a_slow_pattern_match(
    ctx: ScenarioContext,
) -> None:
    result = run_in_app_container(_COMPILER_TIMEOUT_PROBE, timeout=20.0)
    output = result.stdout + result.stderr

    assert "SMOKE_COMPILER_TIMEOUT_PROBE" in output, (
        f"the detection_compiler_timeout probe did not complete; output: {output!r}"
    )
    assert "burning match=None timed_out=True" in output, (
        "detection_compiler_timeout=0.1 did not flag a pattern whose search() "
        f"used 0.3s of CPU; probe output: {output!r}"
    )
    assert "waiting match=None timed_out=False" in output, (
        "a search() that only waited 0.5s without using CPU must not count "
        f"against detection_compiler_timeout; probe output: {output!r}"
    )


SLOW_REQUEST_CONFIG = {
    "detection_compiler_timeout": 0.1,
    "excluded_detection_headers": EXCLUDED_HEADERS,
    "smoke_slow_pattern": "(a+)+$",
}


@scenario(covers={"detection_compiler_timeout"}, config=SLOW_REQUEST_CONFIG)
def a_request_whose_scan_overruns_the_compiler_timeout_logs_the_warning(
    ctx: ScenarioContext,
) -> None:
    mark = ctx.stack.logs.mark()
    ctx.client.get("/basic/ip", params={"q": "a" * 23 + "!"})

    lines = ctx.stack.logs.lines_since(mark, "Pattern timeout:")
    assert any("(a+)+$" in line for line in lines), (
        "a request whose regex scan used more than detection_compiler_timeout "
        f"of CPU did not log the documented Pattern timeout warning: {lines!r}"
    )


BODY_READ_TIMEOUT_CONFIG = {
    "body_read_timeout": 0.5,
    "fail_secure": True,
    "excluded_detection_headers": EXCLUDED_HEADERS,
}


@scenario(covers={"body_read_timeout"}, config=BODY_READ_TIMEOUT_CONFIG)
def body_read_timeout_answers_408_on_an_idle_body(ctx: ScenarioContext) -> None:
    payload = b'{"note": "<script>alert(1)</script>"}'
    headers = {"Content-Type": "application/json"}

    fast_status, _headers, _body = send_slow_body(
        "/basic/echo", headers, payload, stall_seconds=0.0
    )
    assert fast_status == 400, (
        "the same body without a stall should still be blocked by detection, "
        f"got {fast_status}"
    )

    brief_status, _headers, _body = send_slow_body(
        "/basic/echo", headers, payload, stall_seconds=0.2
    )
    assert brief_status == 400, (
        "a pause shorter than body_read_timeout=0.5 is not idle: the body is "
        f"read and scanned, got {brief_status}"
    )

    idle_status, _headers, idle_body = send_slow_body(
        "/basic/echo", headers, payload, stall_seconds=2.0
    )
    assert idle_status == 408, (
        "body_read_timeout=0.5 is an idle timeout: a client that sends no body "
        "byte for 2s makes the adapter's read_body_prefix_until_idle raise "
        "BodyReadStalledError, and guard-core answers 408 under fail_secure "
        f"instead of skipping detection; got {idle_status} body={idle_body!r}"
    )


_SYNC_CONCURRENCY_PROBE = """
import json
import threading
import time

from guard_core.sync._utils.body_reader import _safe_read

start = time.monotonic()
events = []
lock = threading.Lock()


def make_reader(tag):
    def reader():
        with lock:
            events.append((tag, "start", time.monotonic() - start))
        time.sleep(1.0)
        with lock:
            events.append((tag, "end", time.monotonic() - start))
        return b"x"

    return reader


def call(tag):
    _safe_read(make_reader(tag), timeout=10.0, max_concurrent=1)


t1 = threading.Thread(target=call, args=("A",))
t2 = threading.Thread(target=call, args=("B",))
t1.start()
time.sleep(0.2)
t2.start()
t1.join(timeout=60)
assert not t1.is_alive(), t1.name
t2.join(timeout=60)
assert not t2.is_alive(), t2.name

print("SMOKE_SYNC_PROBE " + json.dumps(events))
"""

_SYNC_PROBE_MARKER = re.compile(r"SMOKE_SYNC_PROBE (\[.*\])")


def _sync_concurrency_probe_events() -> list[tuple[str, str, float]] | None:
    result = run_in_app_container(_SYNC_CONCURRENCY_PROBE, timeout=20.0)
    match = _SYNC_PROBE_MARKER.search(result.stdout + result.stderr)
    if not match:
        return None
    events: list[tuple[str, str, float]] = json.loads(match.group(1))
    return events


@scenario(
    covers={"sync_body_read_max_concurrent"},
    config={"excluded_detection_headers": EXCLUDED_HEADERS},
)
def sync_body_read_max_concurrent_serializes_reads(ctx: ScenarioContext) -> None:
    events = _sync_concurrency_probe_events()
    assert events is not None, (
        "the sync_body_read_max_concurrent probe produced no parsable output"
    )

    by_tag = {(tag, kind): timestamp for tag, kind, timestamp in events}
    assert {"A", "B"} <= {tag for tag, _kind, _timestamp in events}, events

    a_end = by_tag[("A", "end")]
    b_start = by_tag[("B", "start")]
    assert b_start >= a_end - 0.2, (
        f"max_concurrent=1 should serialize the two reads; B started at "
        f"{b_start:.2f}s, before A finished at {a_end:.2f}s: {events}"
    )


_ASYNC_SLOT_PROBE = """
import asyncio
import json
import logging
import types

logging.disable(logging.CRITICAL)

from guard_core._utils.body_reader import _read_capped_body_or_raise
from guard_core.exceptions import BodyReadSlotsExhaustedError
from guard_core.models import SecurityConfig


class _Request:
    headers = {"content-length": "4"}

    def __init__(self):
        self.state = types.SimpleNamespace()

    async def read_body_prefix_until_idle(self, max_bytes, idle_timeout):
        await asyncio.sleep(1.0)
        return b"slow"


async def attempt(config):
    try:
        body = await _read_capped_body_or_raise(_Request(), config)
        return "read" if body else "empty"
    except BodyReadSlotsExhaustedError:
        return "slot_wait_expired"


async def run(limit):
    config = SecurityConfig(
        enable_redis=False, async_body_read_max_concurrent=limit, body_read_timeout=0.3
    )
    first = asyncio.ensure_future(attempt(config))
    await asyncio.sleep(0.1)
    second = await attempt(config)
    return [await first, second]


print("SMOKE_ASYNC_SLOT_PROBE " + json.dumps(
    {"limit_1": asyncio.run(run(1)), "no_limit": asyncio.run(run(None))}
))
"""

_ASYNC_SLOT_PROBE_MARKER = re.compile(r"SMOKE_ASYNC_SLOT_PROBE (\{.*\})")


@scenario(
    covers={"async_body_read_max_concurrent"},
    config={"excluded_detection_headers": EXCLUDED_HEADERS},
)
def async_body_read_max_concurrent_gives_the_slot_wait_outcome(
    ctx: ScenarioContext,
) -> None:
    result = run_in_app_container(_ASYNC_SLOT_PROBE, timeout=20.0)
    match = _ASYNC_SLOT_PROBE_MARKER.search(result.stdout + result.stderr)
    assert match, "the async_body_read_max_concurrent probe produced no parsable output"
    outcomes: dict[str, list[str]] = json.loads(match.group(1))

    assert outcomes["limit_1"] == ["read", "slot_wait_expired"], (
        "with one slot, the second read must wait past body_read_timeout and "
        f"give the slot-wait outcome, not a silent skip: {outcomes}"
    )
    assert outcomes["no_limit"] == ["read", "read"], (
        f"the default has no limit, so both reads must run at once: {outcomes}"
    )


_SCAN_BUDGET_PROBE = """
import asyncio
import logging
import types

logging.disable(logging.CRITICAL)

from guard_core._utils import detection_scan
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt


class _Clock:
    now = 0.0

    @classmethod
    def tick(cls):
        cls.now += 1.0
        return cls.now


detection_scan._thread_cpu_seconds = _Clock.tick


class _Request:
    headers = {}
    url_path = "/"
    url_scheme = "http"
    url_full = "http://smoke/"
    method = "GET"
    client_host = "203.0.113.9"
    scope = {}
    state = types.SimpleNamespace()
    query_params = {"q": "select name from the users table where the quick brown fox"}

    async def body(self):
        return b""


async def main():
    config = SecurityConfig(detection_max_scan_seconds=0.1)
    result = await detect_penetration_attempt(_Request(), config)
    print(f"SMOKE_SCAN_BUDGET_PROBE threat={result.is_threat} "
          f"info={result.trigger_info!r}", flush=True)


asyncio.run(main())
"""


@scenario(
    covers={"detection_max_scan_seconds"},
    config={**COMPILER_TIMEOUT_CONFIG, "detection_max_scan_seconds": 0.1},
)
def detection_max_scan_seconds_flags_a_request_that_exhausts_the_budget(
    ctx: ScenarioContext,
) -> None:
    result = run_in_app_container(_SCAN_BUDGET_PROBE, timeout=20.0)
    output = result.stdout + result.stderr

    assert "SMOKE_SCAN_BUDGET_PROBE" in output, (
        f"the detection_max_scan_seconds probe did not complete; output: {output!r}"
    )
    assert "threat=True" in output and "scan_time_budget_exhausted" in output, (
        "detection_max_scan_seconds=0.1 did not flag a request whose regex CPU "
        f"time exceeded the budget; probe output: {output!r}"
    )
