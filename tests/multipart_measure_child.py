import asyncio
import codecs
import gc
import importlib
import inspect
import json
import logging
import os
import subprocess
import sys
import threading
import time
import tracemalloc
from collections.abc import Awaitable, Callable, Coroutine
from concurrent.futures import Future, ThreadPoolExecutor
from email.feedparser import FeedParser
from email.message import Message
from email.policy import Policy
from pathlib import Path
from typing import Any, ParamSpec, TypeVar, cast

# Memory and cost of one multipart scan, measured in a fresh process per side. In one
# process the same scan peaks 1.5 to 3 KB apart from one run to the next (the scan
# yields on elapsed wall time, and what ran before in the process, coverage included,
# changes what is allocated), so a margin of a few hundred bytes needs a process with
# no tracer, a fixed clock and the request run once before it is measured.

_P = ParamSpec("_P")
_T = TypeVar("_T")
_STEP_SECONDS = 1.3e-6
_EPOCH_SECONDS = 1.7e9
_STANDARD_READ_BYTES = 8192
_ROOT = Path(__file__).resolve().parent.parent
_COVERAGE_VARIABLES = ("COVERAGE_PROCESS_START", "COVERAGE_PROCESS_CONFIG")
_CAP_LINE = "detection_max_scan_values"


def _replace(module: object, name: str, value: object) -> None:
    setattr(module, name, value)


def run_child(package: str, side: str, cells: list[dict[str, Any]]) -> dict[str, Any]:
    # package is "guard_core" or "guard_core.sync"; side is "head" or "reference" (the
    # standard 8 KiB feed of v4.4.0, and with the shallow-nesting walk off).
    environment = {
        name: value
        for name, value in os.environ.items()
        if name not in _COVERAGE_VARIABLES and not name.startswith("COV_CORE_")
    }
    environment.update(PYTHONHASHSEED="0", PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run(
        [sys.executable, "-B", "-m", "tests.multipart_measure_child"],
        input=json.dumps({"package": package, "side": side, "cells": cells}),
        capture_output=True,
        text=True,
        cwd=_ROOT,
        env=environment,
        timeout=900,
        check=True,
    )
    result: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    return result


def run_both(
    package: str, cells: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    # (head cell, reference cell) pairs; every child must have run with no tracer
    # but the cost counter, which the parent asserts from the child's own report.
    pairs: list[list[dict[str, Any]]] = []
    for side in ("head", "reference"):
        done = run_child(package, side, cells)
        report = done["report"]
        assert not report["coverage_imported"]
        assert not report["settrace"]
        assert not report["setprofile"]
        assert not report["monitoring_tools"]
        pairs.append(done["cells"])
    return list(zip(pairs[0], pairs[1], strict=True))


def _standard_feed_of(policy: Policy) -> Callable[[str, str | bytes], Message]:
    def feed(header: str, body: str | bytes) -> Message:
        feeder = FeedParser(policy=policy)
        decoder = codecs.getincrementaldecoder("utf-8")("surrogateescape")
        pending = header
        for at in range(0, len(body), _STANDARD_READ_BYTES):
            piece = body[at : at + _STANDARD_READ_BYTES]
            last = at + _STANDARD_READ_BYTES >= len(body)
            text = piece if isinstance(piece, str) else decoder.decode(piece, last)
            feeder.feed(pending + text)
            pending = ""
        return feeder.close()

    return feed


class _Request:
    def __init__(self, body: bytes, content_type: str) -> None:
        self.url_path = "/upload"
        self.url_scheme = "https"
        self.url_full = "https://test/upload"
        self.method = "POST"
        self.client_host = "127.0.0.1"
        self.query_params: dict[str, str] = {}
        self.headers = {"content-type": content_type, "content-length": str(len(body))}
        self.state = type("State", (), {"__getattr__": lambda _s, _n: None})()
        self.scope: dict[str, Any] = {}
        self._body = body

    def url_replace_scheme(self, scheme: str) -> str:
        return f"{scheme}://test/upload"


class _SyncRequest(_Request):
    def body(self) -> bytes:
        return self._body


class _AsyncRequest(_Request):
    async def body(self) -> bytes:
        return self._body


class _Clock:
    # Every guard_core read of time.monotonic, time.thread_time and time.process_time
    # returns n * STEP, n counting the reads of the calling thread (WP865 round 5).
    def __init__(self) -> None:
        self._local = threading.local()

    def read(self) -> float:
        count = getattr(self._local, "n", 0) + 1
        self._local.n = count
        return count * _STEP_SECONDS

    def read_epoch(self) -> float:
        return _EPOCH_SECONDS + self.read()

    def install(self) -> None:
        clock = self

        class _TimeShim:
            monotonic = staticmethod(clock.read)
            thread_time = staticmethod(clock.read)
            process_time = staticmethod(clock.read)
            time = staticmethod(clock.read_epoch)

            def __getattr__(self, name: str) -> object:
                return getattr(time, name)

        # a log record reads the wall clock when it is built and keeps a float or an
        # int whose size follows its value: one constant for both sides
        class _LogTime:
            time = staticmethod(lambda: _EPOCH_SECONDS)
            time_ns = staticmethod(lambda: int(_EPOCH_SECONDS * 1e9))

            def __getattr__(self, name: str) -> object:
                return getattr(time, name)

        _replace(logging, "time", _LogTime())
        clocks = (time.monotonic, time.thread_time, time.process_time)
        for name, module in list(sys.modules.items()):
            if not name.startswith("guard_core"):
                continue
            if getattr(module, "time", None) is time:
                _replace(module, "time", _TimeShim())
            for attribute, value in list(vars(module).items()):
                if any(value is real for real in clocks):  # from time import ...
                    setattr(module, attribute, clock.read)


class _InlineExecutor(ThreadPoolExecutor):
    # The regex pool's worker keeps freeing its own result and closure after it sets
    # the future, racing the request's thread: the peak moved by hundreds of bytes
    # from one identical run to the next. Both sides run each scan on the calling
    # thread, so the measure holds the scan's own allocations and nothing else.
    def submit(
        self, fn: Callable[_P, _T], /, *args: _P.args, **kwargs: _P.kwargs
    ) -> "Future[_T]":
        future: Future[_T] = Future()
        try:
            future.set_result(fn(*args, **kwargs))
        except BaseException as error:
            future.set_exception(error)
        return future


class _CapLines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.seen = False

    def emit(self, record: logging.LogRecord) -> None:
        self.seen = self.seen or _CAP_LINE in str(record.msg)


def _tracers_in_use() -> dict[str, object]:
    monitoring = getattr(sys, "monitoring", None)
    tools = [
        tool_id
        for tool_id in range(6)
        if monitoring is not None and monitoring.get_tool(tool_id) is not None
    ]
    return {
        "coverage_imported": "coverage" in sys.modules,
        "settrace": sys.gettrace() is not None,
        "setprofile": sys.getprofile() is not None,
        "monitoring_tools": tools,
    }


class _Scan:
    def __init__(self, package: str) -> None:
        self.package = package
        utils = importlib.import_module(f"{package}.utils")
        self.detect = utils.detect_penetration_attempt
        self.is_async = inspect.iscoroutinefunction(self.detect)
        self.form_scan = importlib.import_module(f"{package}._utils.body_form_scan")
        scan = importlib.import_module(f"{package}._utils.detection_scan")
        self.budget = scan._scan_value_budget
        self.default_cap = importlib.import_module(
            f"{package}._utils.detection_config"
        )._DEFAULT_MAX_SCAN_VALUES
        models = importlib.import_module("guard_core.models")
        self.config_class = (
            models.SecurityConfig if self.is_async else models.SyncSecurityConfig
        )
        self.patterns = importlib.import_module(
            f"{package}.handlers.suspatterns_handler"
        ).sus_patterns_handler
        self.patterns.configure(self.config_class())
        compiler = importlib.import_module(f"{package}.detection_engine.compiler")
        _replace(compiler, "_shared_executor", _InlineExecutor())
        self.loop = asyncio.new_event_loop() if self.is_async else None
        if self.loop is not None:
            self.loop.set_default_executor(_InlineExecutor())

    def _run(self, outcome: Coroutine[object, object, object] | object) -> None:
        if self.loop is not None:
            self.loop.run_until_complete(
                cast(Coroutine[object, object, object], outcome)
            )

    def once(self, cell: dict[str, Any]) -> None:
        # the monitor keeps every scan's timings, so each scan starts from the same
        # empty history
        monitor = self.patterns._performance_monitor
        monitor.recent_metrics.clear()
        monitor.pattern_stats.clear()
        body: str = cell["body"]
        content_type = "multipart/form-data; boundary=B1"
        if cell["form"] == "str":
            with self.budget(self.default_cap):
                self._run(
                    self.form_scan._scan_multipart_body_in_budget(
                        body, content_type, set(), None, "127.0.0.1", "c", None
                    )
                )
            return
        request_class = _AsyncRequest if self.is_async else _SyncRequest
        request = request_class(body.encode(), content_type)
        config = (
            self.config_class(enable_redis=False)
            if cell["cap"] is None
            else self.config_class(
                enable_redis=False, detection_max_scan_values=cell["cap"]
            )
        )
        self._run(self.detect(request, config))


def _count_yields(package: str, counter: list[int]) -> None:
    for name, module in list(sys.modules.items()):
        original = getattr(module, "_yield_to_event_loop", None)
        if not name.startswith(package) or original is None:
            continue
        if inspect.iscoroutinefunction(original):

            async def counted_async(
                _o: Callable[[], Awaitable[None]] = original,
            ) -> None:
                counter[0] += 1
                await _o()

            _replace(module, "_yield_to_event_loop", counted_async)
        else:

            def counted(_o: Callable[[], None] = original) -> None:
                counter[0] += 1
                _o()

            _replace(module, "_yield_to_event_loop", counted)


def _measure(scan: _Scan, cell: dict[str, Any], clock: _Clock) -> dict[str, Any]:
    handler = _CapLines()
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.WARNING)
    scan.once(cell)  # the measured request itself, unmeasured: lazy work lands here
    clock.install()
    gc.collect()
    gc.disable()
    tracemalloc.start()
    try:
        scan.once(cell)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
        gc.enable()
    calls = [0]

    def count(_frame: object, event: str, _arg: object) -> None:
        calls[0] += event in ("call", "c_call")

    yields = [0]
    _count_yields(scan.package, yields)
    gc.collect()
    gc.disable()
    sys.setprofile(count)
    try:
        scan.once(cell)
    finally:
        sys.setprofile(None)
        gc.enable()
    logging.getLogger().removeHandler(handler)
    return {
        "label": cell["label"],
        "peak": peak,
        "calls": calls[0],
        "yields": yields[0],
        "cap_line": handler.seen,
    }


def main() -> None:
    job = json.loads(sys.stdin.read())
    logging.disable(logging.NOTSET)
    scan = _Scan(job["package"])
    if job["side"] == "reference":
        policy = scan.form_scan._TEXT_HEADERS_POLICY
        _replace(scan.form_scan, "_feed_header_then_body", _standard_feed_of(policy))
        _replace(scan.form_scan, "_nests_past_shallow", lambda _body: False)
    report = _tracers_in_use()
    clock = _Clock()
    cells = [_measure(scan, cell, clock) for cell in job["cells"]]
    report["gc_around_tracemalloc"] = "collect, disable, tracemalloc, enable"
    report["python"] = sys.version.split()[0]
    report["package_file"] = sys.modules[job["package"]].__file__
    print(json.dumps({"report": report, "cells": cells}), flush=True)


if __name__ == "__main__":
    main()
