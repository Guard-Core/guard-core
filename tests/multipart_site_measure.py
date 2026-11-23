import gc
import json
import logging
import os
import subprocess
import sys
import tracemalloc
from collections.abc import Callable
from types import CodeType, FrameType
from typing import Any

from tests.multipart_measure_child import (
    _COVERAGE_VARIABLES,
    _ROOT,
    _CapLines,
    _Clock,
    _replace,
    _Scan,
    _standard_feed_of,
    _tracers_in_use,
)

# Where a multipart scan holds memory, by allocation site (D-366). Each side runs in a
# fresh child with no tracer but the one that records which code objects the measured
# request runs. A site is head-only when its innermost frame sits in code only head
# ran, reference-only when only the reference ran it, shared when both did. Head holds
# no more at head-only sites than the reference at reference-only ones, after the parse
# and at the peak; shared sites are not gated, their counts move with the heap layout.

FRAMES = 25
POINTS = ("after_parse", "peak")
_SIDES = ("head", "reference")
_MONITOR_TOOL = 3


def _lines_of(code: CodeType) -> list[int]:
    return sorted({line for _s, _e, line in code.co_lines() if line is not None})


def _code_key(code: CodeType) -> str:
    return f"{code.co_filename}|{code.co_name}|{code.co_firstlineno}"


def _executed_code(run: Callable[[], None]) -> dict[str, list[int]]:
    seen: dict[int, CodeType] = {}
    monitoring = getattr(sys, "monitoring", None)
    if monitoring is not None:
        events = monitoring.events
        monitoring.use_tool_id(_MONITOR_TOOL, "wp864")

        def started(code: CodeType, _offset: int) -> object:
            seen[id(code)] = code
            return monitoring.DISABLE

        monitoring.register_callback(_MONITOR_TOOL, events.PY_START, started)
        monitoring.set_events(_MONITOR_TOOL, events.PY_START)
        try:
            run()
        finally:
            monitoring.set_events(_MONITOR_TOOL, 0)
            monitoring.register_callback(_MONITOR_TOOL, events.PY_START, None)
            monitoring.free_tool_id(_MONITOR_TOOL)
    else:

        def profiled(frame: FrameType, event: str, _arg: object) -> None:
            if event == "call":
                seen[id(frame.f_code)] = frame.f_code

        sys.setprofile(profiled)
        try:
            run()
        finally:
            sys.setprofile(None)
    return {_code_key(code): _lines_of(code) for code in seen.values()}


def _statistics_of(snapshot: tracemalloc.Snapshot) -> list[list[Any]]:
    # [bytes, [[file, line], ...]] per distinct traceback, the innermost frame last
    return [
        [stat.size, [[frame.filename, frame.lineno] for frame in stat.traceback]]
        for stat in snapshot.statistics("traceback")
    ]


def _prepared(job: dict[str, Any]) -> tuple[_Scan, _Clock, _CapLines]:
    logging.disable(logging.NOTSET)
    scan = _Scan(job["package"])
    if job["side"] == "reference":
        policy = scan.form_scan._TEXT_HEADERS_POLICY
        _replace(scan.form_scan, "_feed_header_then_body", _standard_feed_of(policy))
        _replace(scan.form_scan, "_nests_past_shallow", lambda _body: False)
    clock = _Clock()
    handler = _CapLines()
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.WARNING)
    scan.once(job["cell"])  # lazy work lands here, outside every measure
    clock.install()
    gc.collect()
    return scan, clock, handler


def _snapshot_after_parse(
    scan: _Scan, cell: dict[str, Any], frames: int
) -> list[list[Any]]:
    form_scan = scan.form_scan
    real = form_scan._multipart_text_parts
    taken: list[tracemalloc.Snapshot] = []

    def parse_then_snapshot(*args: object, **kwargs: object) -> object:
        parts = real(*args, **kwargs)
        taken.append(tracemalloc.take_snapshot())
        return parts

    _replace(form_scan, "_multipart_text_parts", parse_then_snapshot)
    gc.disable()
    tracemalloc.start(frames)
    try:
        scan.once(cell)
        statistics = _statistics_of(taken[0])
    finally:
        tracemalloc.stop()
        gc.enable()
        _replace(form_scan, "_multipart_text_parts", real)
    return statistics


def _call_index_of_peak(scan: _Scan, cell: dict[str, Any], frames: int) -> int:
    index = [0]
    best = [0, 0]

    def profiled(_frame: object, event: str, _arg: object) -> None:
        if event in ("call", "c_call"):
            index[0] += 1
            current = tracemalloc.get_traced_memory()[0]
            if current > best[0]:
                best[:] = [current, index[0]]

    gc.collect()
    gc.disable()
    tracemalloc.start(frames)
    sys.setprofile(profiled)
    try:
        scan.once(cell)
    finally:
        sys.setprofile(None)
        tracemalloc.stop()
        gc.enable()
    return best[1]


def _snapshot_at_call(
    scan: _Scan, cell: dict[str, Any], target: int, frames: int
) -> list[list[Any]]:
    index = [0]
    taken: list[tracemalloc.Snapshot] = []

    def profiled(_frame: object, event: str, _arg: object) -> None:
        if event in ("call", "c_call"):
            index[0] += 1
            if index[0] == target and not taken:
                taken.append(tracemalloc.take_snapshot())

    gc.disable()
    tracemalloc.start(frames)
    sys.setprofile(profiled)
    try:
        scan.once(cell)
        statistics = _statistics_of(taken[0])
    finally:
        sys.setprofile(None)
        tracemalloc.stop()
        gc.enable()
    return statistics


def _child_after_parse_and_peak_index(job: dict[str, Any]) -> dict[str, Any]:
    report = _tracers_in_use()
    scan, _clock, _handler = _prepared(job)
    after_parse = _snapshot_after_parse(scan, job["cell"], job["frames"])
    return {
        "report": report,
        "after_parse": after_parse,
        "peak_index": _call_index_of_peak(scan, job["cell"], 1),
    }


def _child_peak_and_code(job: dict[str, Any]) -> dict[str, Any]:
    report = _tracers_in_use()
    scan, _clock, handler = _prepared(job)
    peak = _snapshot_at_call(scan, job["cell"], job["peak_index"], job["frames"])
    gc.collect()
    code = _executed_code(lambda: scan.once(job["cell"]))
    return {"report": report, "peak": peak, "code": code, "cap_line": handler.seen}


_CHILDREN: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "after_parse_and_peak_index": _child_after_parse_and_peak_index,
    "peak_and_code": _child_peak_and_code,
}


def _run_child(job: dict[str, Any]) -> dict[str, Any]:
    environment = {
        name: value
        for name, value in os.environ.items()
        if name not in _COVERAGE_VARIABLES and not name.startswith("COV_CORE_")
    }
    environment.update(PYTHONHASHSEED=job.get("hash_seed", "0"))
    environment.update(PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run(
        [sys.executable, "-B", "-m", "tests.multipart_site_measure"],
        input=json.dumps(job),
        capture_output=True,
        text=True,
        cwd=_ROOT,
        env=environment,
        timeout=900,
        check=True,
    )
    result: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    report = result["report"]
    assert not report["coverage_imported"]
    assert not report["settrace"]
    assert not report["setprofile"]
    assert not report["monitoring_tools"]
    return result


def _side_run(
    package: str, side: str, cell: dict[str, Any], hash_seed: str, frames: int
) -> dict[str, Any]:
    job = {
        "package": package,
        "side": side,
        "cell": cell,
        "hash_seed": hash_seed,
        "frames": frames,
    }
    first = _run_child({**job, "child": "after_parse_and_peak_index"})
    second = _run_child(
        {**job, "child": "peak_and_code", "peak_index": first["peak_index"]}
    )
    return {
        "after_parse": first["after_parse"],
        "peak": second["peak"],
        "code": second["code"],
        "peak_index": first["peak_index"],
        "cap_line": second["cap_line"],
    }


def _who_ran(runs: dict[str, dict[str, Any]]) -> dict[tuple[str, int], str]:
    # (file, line) -> "head", "reference" or "shared": which sides ran a code object
    # that covers the line
    ran: dict[tuple[str, int], set[str]] = {}
    for side, run in runs.items():
        for key, lines in run["code"].items():
            filename = key.split("|")[0]
            for line in lines:
                ran.setdefault((filename, line), set()).add(side)
    return {
        site: "shared" if len(sides) == 2 else next(iter(sides))
        for site, sides in ran.items()
    }


def _bytes_by_kind(
    statistics: list[list[Any]], who: dict[tuple[str, int], str], side: str
) -> dict[str, int]:
    held = {"side_only": 0, "shared": 0, "unclassified": 0, "through_side_only": 0}
    for size, frames in statistics:
        innermost = who.get((frames[-1][0], frames[-1][1]))
        if innermost == side:
            held["side_only"] += size
        elif innermost == "shared":
            held["shared"] += size
        else:
            held["unclassified"] += size
        if any(who.get((name, line)) == side for name, line in frames):
            held["through_side_only"] += size
    return held


def _only_code(runs: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    ran = {side: set(run["code"]) for side, run in runs.items()}
    return {
        side: sorted(ran[side] - ran[other])
        for side, other in (("head", "reference"), ("reference", "head"))
    }


def measure_cell(
    package: str, cell: dict[str, Any], hash_seed: str = "0", frames: int = 1
) -> dict[str, Any]:
    # frames: the traceback depth kept; the innermost frame, which decides a site, is
    # the same at every depth, a deeper one only adds the bytes passing through a
    # side-only frame (the report line)
    runs = {side: _side_run(package, side, cell, hash_seed, frames) for side in _SIDES}
    who = _who_ran(runs)
    held = {
        point: {side: _bytes_by_kind(runs[side][point], who, side) for side in _SIDES}
        for point in POINTS
    }
    return {
        "label": cell["label"],
        "held": held,
        "only_code": _only_code(runs),
        "peak_index": {side: runs[side]["peak_index"] for side in _SIDES},
        "cap_line": {side: runs[side]["cap_line"] for side in _SIDES},
        "sites": {
            point: {
                side: sorted(
                    (
                        [frames[-1][0], frames[-1][1], size]
                        for size, frames in runs[side][point]
                        if who.get((frames[-1][0], frames[-1][1])) == side
                    ),
                    key=lambda site: (site[0], site[1]),
                )
                for side in _SIDES
            }
            for point in POINTS
        },
    }


def side_only_bytes(measured: dict[str, Any], point: str) -> tuple[int, int]:
    held = measured["held"][point]
    return held["head"]["side_only"], held["reference"]["side_only"]


def main() -> None:
    job = json.loads(sys.stdin.read())
    print(json.dumps(_CHILDREN[job["child"]](job)), flush=True)


if __name__ == "__main__":
    main()
