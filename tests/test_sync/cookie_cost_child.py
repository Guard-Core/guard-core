"""One cost cell of the cookie header scan, counted in this process (no coverage, no
tracer but the counter). Usage: cookie_cost_child.py <package> <reference module>
<ref|head> <cookie header> [char cap]. Prints a JSON report.

Determinism: the performance monitor reads the clock and the regex loop yields on a
time slice, so the child switches both off the same way for either side; the counts
after four warm-up calls are then exact.
"""

from __future__ import annotations

import gc
import importlib
import inspect
import json
import sys
from collections.abc import Callable
from types import FrameType
from typing import TypeAlias

TraceFunction: TypeAlias = "Callable[[FrameType, str, object], TraceFunction | None]"

package, reference_module, side, cookie = sys.argv[1:5]
char_cap = int(sys.argv[5]) if len(sys.argv) > 5 else 0
report: dict[str, object] = {
    "coverage": "coverage" in sys.modules,
    "trace": sys.gettrace() is not None,
    "profile": sys.getprofile() is not None,
}
if sys.version_info >= (3, 12):
    report["monitoring"] = [i for i in range(6) if sys.monitoring.get_tool(i)]
detection_scan = importlib.import_module(f"{package}._utils.detection_scan")
detection_config = importlib.import_module(f"{package}._utils.detection_config")
body_scan = importlib.import_module(f"{package}._utils.body_content_scan")
handler_module = importlib.import_module(f"{package}.handlers.suspatterns_handler")
regex_module = importlib.import_module(f"{package}.handlers._suspatterns_regex")
is_sync = package.endswith("sync")
conftest = importlib.import_module(
    "tests.test_sync.conftest" if is_sync else "tests.conftest"
)
models = importlib.import_module("guard_core.models")

handler = handler_module.sus_patterns_handler
handler.configure(
    getattr(models, "SyncSecurityConfig" if is_sync else "SyncSecurityConfig")()
)
handler._detection_state = handler._detection_state._replace(performance_monitor=None)
regex_module.__dict__["_EVENT_LOOP_SLICE_SECONDS"] = 3600.0
scan = (
    importlib.import_module(reference_module)._scan_headers
    if side == "ref"
    else body_scan._scan_headers
)
headers = {"Accept": "text/html", "Host": "example.com"}
if cookie:
    headers = {"Cookie": cookie, **headers}
request = getattr(
    conftest, "SyncMockGuardRequest" if is_sync else "SyncMockGuardRequest"
)(headers=headers)
loop = importlib.import_module("asyncio").new_event_loop()
ops = calls = 0


def _count_op(_f: FrameType, event: str, _a: object) -> TraceFunction | None:
    global ops
    ops += event == "opcode"
    return _count_op


def _trace(frame: FrameType, _e: str, _a: object) -> TraceFunction | None:
    frame.f_trace = _count_op
    frame.f_trace_opcodes = True
    return _count_op


def _profile(_f: FrameType, event: str, _a: object) -> None:
    global calls
    calls += event == "c_call"


def one_call(measure: bool) -> tuple[bool, int, int]:
    global ops, calls
    ops = calls = 0
    with detection_scan._scan_value_budget(
        detection_config._DEFAULT_MAX_SCAN_VALUES,
        **({"max_scan_chars": char_cap} if char_cap else {}),
    ):
        gc.collect()
        gc.disable()
        if measure:
            sys.settrace(_trace)
            sys.setprofile(_profile)
        result = scan(request, set(), None, "1.2.3.4", "c", None)
        if inspect.isawaitable(result):
            result = loop.run_until_complete(result)
        sys.settrace(None)
        sys.setprofile(None)
        gc.enable()
    return result[0], ops, calls


for _ in range(4):
    one_call(False)
runs = [one_call(True) for _ in range(3)]
report.update(
    {
        "hit": runs[0][0],
        "ops": [r[1] for r in runs],
        "ccalls": [r[2] for r in runs],
        "file": body_scan.__file__,
    }
)
print(json.dumps(report))
