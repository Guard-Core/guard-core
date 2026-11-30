import gc
import json
import logging
import operator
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


def _no_profile(_frame: object, _event: str, _arg: object) -> None:
    return None


def _prepared(job: dict[str, Any]) -> tuple[_Scan, _Clock, _CapLines]:
    # Three things that move a measured byte without the scan moving it. (M1) On 3.12+
    # sys.setprofile allocates about 136 B per code object on its first run under a
    # profiler and keeps it at the def line: one warm run of the measured request under
    # a no-op profiler pays it here. (M3) The fixed clock counts reads across runs, so
    # a run started at another count takes other paths: every run starts it at 0. (M2)
    # Each snapshot is preceded by gc.collect() (see _collected_snapshot).
    logging.disable(logging.NOTSET)
    scan = _Scan(job["package"])
    if job["side"] == "reference":
        policy = scan.form_scan._TEXT_HEADERS_POLICY
        _replace(scan.form_scan, "_feed_header_then_body", _standard_feed_of(policy))
        _replace(scan.form_scan, "_nests_past_shallow", operator.not_)
    clock = _Clock()
    handler = _CapLines()
    logging.getLogger().addHandler(handler)
    logging.getLogger().setLevel(logging.WARNING)
    scan.once(job["cell"])  # lazy work lands here, outside every measure
    clock.install()
    run_once = scan.once

    def once_from_clock_zero(cell: dict[str, Any]) -> None:
        clock._local.n = 0
        run_once(cell)

    _replace(scan, "once", once_from_clock_zero)
    sys.setprofile(_no_profile)
    try:
        scan.once(job["cell"])
    finally:
        sys.setprofile(None)
    gc.collect()
    return scan, clock, handler


def _live_def_lines() -> list[list[Any]]:
    # (file, co_firstlineno) of every function on the stack at a snapshot: under a
    # profiler each carries a frame object at its def line, which is not a leftover
    live = []
    frame: FrameType | None = sys._getframe(1)
    while frame is not None:
        live.append([frame.f_code.co_filename, frame.f_code.co_firstlineno])
        frame = frame.f_back
    return live


def _collected_snapshot() -> tuple[tracemalloc.Snapshot, int, list[list[Any]]]:
    # gc.collect() empties the type freelists (blocks the scan freed but the type keeps
    # parked, still attributed to the line that first allocated them) and collects
    # unreachable cycles; the number it collects is reported, so cyclic garbage is seen.
    collected = gc.collect()
    return tracemalloc.take_snapshot(), collected, _live_def_lines()


def _snapshot_after_parse(
    scan: _Scan, cell: dict[str, Any], frames: int
) -> tuple[list[list[Any]], int, list[list[Any]]]:
    form_scan = scan.form_scan
    real = form_scan._multipart_text_parts
    taken: list[tuple[tracemalloc.Snapshot, int, list[list[Any]]]] = []

    def parse_then_snapshot(*args: object, **kwargs: object) -> object:
        parts = real(*args, **kwargs)
        taken.append(_collected_snapshot())
        return parts

    _replace(form_scan, "_multipart_text_parts", parse_then_snapshot)
    gc.collect()  # the cycles an earlier run left are not this run's
    gc.disable()
    tracemalloc.start(frames)
    try:
        scan.once(cell)
        statistics = _statistics_of(taken[0][0])
    finally:
        tracemalloc.stop()
        gc.enable()
        _replace(form_scan, "_multipart_text_parts", real)
    return statistics, taken[0][1], taken[0][2]


def _peak_call_index(scan: _Scan, cell: dict[str, Any]) -> tuple[int, int]:
    # the call index of the traced-memory maximum, and the calls of the run (the
    # event of the sys.setprofile(None) that ends it is the last one)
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
    tracemalloc.start(1)
    sys.setprofile(profiled)
    try:
        scan.once(cell)
    finally:
        sys.setprofile(None)
        tracemalloc.stop()
        gc.enable()
    return best[1], index[0]


def _snapshot_at_call(
    scan: _Scan, cell: dict[str, Any], target: int, frames: int
) -> tuple[list[list[Any]], int, list[list[Any]], int]:
    # one run, one snapshot at call `target` after a collect (a collect makes the calls
    # after it differ from a run without one, so a second target in the run would not
    # be the same call); the calls of the run are returned for the report
    index = [0]
    taken: list[tuple[tracemalloc.Snapshot, int, list[list[Any]]]] = []

    def profiled(_frame: object, event: str, _arg: object) -> None:
        if event in ("call", "c_call"):
            index[0] += 1
            if index[0] == target and not taken:
                taken.append(_collected_snapshot())

    gc.disable()
    tracemalloc.start(frames)
    sys.setprofile(profiled)
    try:
        scan.once(cell)
    finally:
        sys.setprofile(None)
        tracemalloc.stop()
        gc.enable()
    return _statistics_of(taken[0][0]), taken[0][1], taken[0][2], index[0]


def _child_after_parse_and_peak_index(job: dict[str, Any]) -> dict[str, Any]:
    report = _tracers_in_use()
    scan, _clock, _handler = _prepared(job)
    # first, so its run has the history of the peak child's measured run (warm run,
    # collect, this run): a collect inside a run changes the calls of the runs after it
    peak_index, calls = _peak_call_index(scan, job["cell"])
    after_parse, collected, live = _snapshot_after_parse(
        scan, job["cell"], job["frames"]
    )
    return {
        "report": report,
        "after_parse": after_parse,
        "collected_after_parse": collected,
        "live_after_parse": live,
        "peak_index": peak_index,
        "calls": calls,
    }


def _child_peak(job: dict[str, Any]) -> dict[str, Any]:
    report = _tracers_in_use()
    scan, _clock, _handler = _prepared(job)
    peak, collected, live, calls = _snapshot_at_call(
        scan, job["cell"], job["peak_index"], job["frames"]
    )
    return {
        "report": report,
        "peak": peak,
        "collected": collected,
        "live": live,
        "calls": calls,
    }


def _child_code(job: dict[str, Any]) -> dict[str, Any]:
    report = _tracers_in_use()
    scan, _clock, handler = _prepared(job)
    code = _executed_code(lambda: scan.once(job["cell"]))
    return {"report": report, "code": code, "cap_line": handler.seen}


_CHILDREN: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
    "after_parse_and_peak_index": _child_after_parse_and_peak_index,
    "peak": _child_peak,
    "code": _child_code,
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
        check=False,
    )
    assert not done.returncode, done.stderr[-2000:]
    result: dict[str, Any] = json.loads(done.stdout.splitlines()[-1])
    report = result["report"]
    assert not report["coverage_imported"]
    assert not report["settrace"]
    assert not report["setprofile"]
    assert not report["monitoring_tools"]
    return result


def _who_ran(runs: list[dict[str, dict[str, Any]]]) -> dict[tuple[str, int], str]:
    # (file, line) -> "head", "reference" or "shared": which sides ran a code object
    # that covers the line, over every launch
    ran: dict[tuple[str, int], set[str]] = {}
    for launch in runs:
        for side, run in launch.items():
            for key, lines in run["code"].items():
                filename = key.split("|")[0]
                for line in lines:
                    ran.setdefault((filename, line), set()).add(side)
    return {
        site: "shared" if len(sides) == 2 else next(iter(sides))
        for site, sides in ran.items()
    }


def _only_code(runs: list[dict[str, dict[str, Any]]]) -> dict[str, list[str]]:
    ran = {
        side: {key for launch in runs for key in launch[side]["code"]}
        for side in _SIDES
    }
    return {
        side: sorted(ran[side] - ran[other])
        for side, other in (("head", "reference"), ("reference", "head"))
    }


def _def_lines_of(keys: list[str]) -> set[tuple[str, int]]:
    # (file, co_firstlineno) of each code object named by a "file|name|firstlineno" key
    return {(key.split("|")[0], int(key.split("|")[2])) for key in keys}


def _bytes_by_kind(
    statistics: list[list[Any]],
    who: dict[tuple[str, int], str],
    side: str,
    side_def_lines: set[tuple[str, int]],
    live: set[tuple[str, int]],
) -> dict[str, int]:
    # def_line: bytes at a side-only site that is the def line of a function only this
    # side ran, and not on the stack at the
    # snapshot (what a profiler's first run of a code object leaves: M1 in a measure
    # shows here, and it must be 0). def_line_live: the same for a function on the
    # stack, whose frame object the profiler made; those bytes stay in side_only.
    held = {
        "side_only": 0,
        "shared": 0,
        "unclassified": 0,
        "through_side_only": 0,
        "def_line": 0,
        "def_line_live": 0,
    }
    for size, frames in statistics:
        innermost = (frames[-1][0], frames[-1][1])
        kind = who.get(innermost)
        if kind == side:
            held["side_only"] += size
        elif kind == "shared":
            held["shared"] += size
        else:
            held["unclassified"] += size
        if any(who.get((name, line)) == side for name, line in frames):
            held["through_side_only"] += size
        if innermost in side_def_lines and kind == side:
            held["def_line_live" if innermost in live else "def_line"] += size
    return held


def _child(
    package: str,
    side: str,
    cell: dict[str, Any],
    hash_seed: str,
    frames: int,
    child: str,
    peak_index: int = 0,
) -> dict[str, Any]:
    job = {
        "package": package,
        "side": side,
        "cell": cell,
        "hash_seed": hash_seed,
        "frames": frames,
        "child": child,
        "peak_index": peak_index,
    }
    return _run_child(job)


def measure_cell(
    package: str,
    cell: dict[str, Any],
    hash_seed: str = "0",
    frames: int = 1,
    launches: int = 1,
) -> dict[str, Any]:
    # frames: the traceback depth kept; the innermost frame, which decides a site, is
    # the same at every depth, a deeper one only adds the bytes passing through a
    # side-only frame (the report line).
    # Peak rule: every call index any launch of either side finds as the traced-memory
    # maximum is collected first; then each side is snapshotted at every index of that
    # set, in every launch (the maximum moves between two modes from one launch to the
    # next, so a single index would be a coin flip).
    firsts = [
        {
            side: _child(
                package, side, cell, hash_seed, frames, "after_parse_and_peak_index"
            )
            for side in _SIDES
        }
        for _ in range(launches)
    ]
    found = {side: {first[side]["peak_index"] for first in firsts} for side in _SIDES}
    # the same logical call on the other side: the reference makes `shift` more calls
    # than head before its peak, so head's call h is the reference's call h + shift
    shift = firsts[0]["reference"]["calls"] - firsts[0]["head"]["calls"]
    indices = sorted(
        found["head"]
        | found["reference"]
        | {max(at + shift, 1) for at in found["head"]}
        | {max(at - shift, 1) for at in found["reference"]}
    )
    # a call index past the calls a side makes holds nothing there (the reference makes
    # more calls than head before its peak, so its peak can lie past the end of head)
    absent = {"peak": [], "collected": 0, "live": [], "calls": 0}
    peaks = [
        {
            side: {
                at: (
                    _child(
                        package,
                        side,
                        cell,
                        hash_seed,
                        frames,
                        "peak",
                        peak_index=at,
                    )
                    if at < firsts[launch][side]["calls"]
                    else absent
                )
                for at in indices
            }
            for side in _SIDES
        }
        for launch in range(launches)
    ]
    # which code a side runs does not move between launches: one child per side
    codes = {
        side: _child(package, side, cell, hash_seed, frames, "code") for side in _SIDES
    }
    who = _who_ran([codes])
    only = _only_code([codes])
    def_lines = {side: _def_lines_of(only[side]) for side in _SIDES}
    points = ["after_parse", *[f"peak@{at}" for at in indices]]

    def run_at(launch: int, side: str, point: str) -> dict[str, Any]:
        # the snapshot of a point as {statistics, collected, live}
        if point == "after_parse":
            first = firsts[launch][side]
            return {
                "statistics": first["after_parse"],
                "collected": first["collected_after_parse"],
                "live": first["live_after_parse"],
            }
        run = peaks[launch][side][int(point.removeprefix("peak@"))]
        return {
            "statistics": run["peak"],
            "collected": run["collected"],
            "live": run["live"],
        }

    def held_at(launch: int, side: str, point: str) -> dict[str, int]:
        taken = run_at(launch, side, point)
        statistics, collected, live = (
            taken["statistics"],
            taken["collected"],
            taken["live"],
        )
        kinds = _bytes_by_kind(
            statistics, who, side, def_lines[side], {(f, n) for f, n in live}
        )
        return {**kinds, "collected": collected}

    return {
        "label": cell["label"],
        "points": points,
        "peak_indices": indices,
        "launches": [
            {
                point: {side: held_at(launch, side, point) for side in _SIDES}
                for point in points
            }
            for launch in range(launches)
        ],
        "calls": [
            {side: firsts[launch][side]["calls"] for side in _SIDES}
            for launch in range(launches)
        ],
        "peak_index": [
            {side: firsts[launch][side]["peak_index"] for side in _SIDES}
            for launch in range(launches)
        ],
        "shift": shift,
        "peak_pairs": sorted(
            [(at, max(at + shift, 1)) for at in found["head"]]
            + [(max(at - shift, 1), at) for at in found["reference"]]
        ),
        "only_code": only,
        "cap_line": {side: codes[side]["cap_line"] for side in _SIDES},
        "sites": [
            {
                point: {
                    side: sorted(
                        (
                            [frames[-1][0], frames[-1][1], size]
                            for size, frames in run_at(launch, side, point)[
                                "statistics"
                            ]
                            if who.get((frames[-1][0], frames[-1][1])) == side
                        ),
                        key=lambda site: (site[0], site[1]),
                    )
                    for side in _SIDES
                }
                for point in points
            }
            for launch in range(launches)
        ],
    }


def side_only_bytes(
    measured: dict[str, Any], point: str, launch: int = 0
) -> tuple[int, int]:
    held = measured["launches"][launch][point]
    return held["head"]["side_only"], held["reference"]["side_only"]


def peak_pairs(measured: dict[str, Any], launch: int = 0) -> list[tuple[int, int]]:
    # the bytes each side holds, side-only, at the same logical call: head's call h
    # against the reference's call h + shift, for every index either side had as its
    # maximum in any launch
    held = measured["launches"][launch]
    return [
        (
            held[f"peak@{at_head}"]["head"]["side_only"],
            held[f"peak@{at_reference}"]["reference"]["side_only"],
        )
        for at_head, at_reference in measured["peak_pairs"]
    ]


def main() -> None:
    job = json.loads(sys.stdin.read())
    print(json.dumps(_CHILDREN[job["child"]](job)), flush=True)


if __name__ == "__main__":
    main()
