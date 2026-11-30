import json
import logging
import math
import re
import subprocess
import sys
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TypeVar

from guard_core.sync._utils.pattern_source_redaction import _SensitiveNameSets
from guard_core.sync._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.sync.detection_engine._redos_cpu_budget import ReachProbeCpuBudget
from guard_core.sync.detection_engine._redos_engine_normalizer import (
    ENGINE_NORMALIZER_SOURCE,
)
from guard_core.sync.detection_engine._redos_limited_child import (
    CPU_LIMIT_PRELUDE,
    HEARTBEAT_CPU_SECONDS,
    killed_by_cpu_limit,
    run_limited_child,
)
from guard_core.sync.detection_engine._redos_probe_batches import (
    _REACH_PROBE_BATCH_SIZE,
    _batched_reach_probe_timings,
    _decode_reach_timing,
    _probe_set_digest,
    _valid_sample,
    _valid_timing_rows,
)
from guard_core.sync.detection_engine._redos_probe_fill import (
    _reach_probe_candidate_builders,
)
from guard_core.sync.detection_engine._redos_reach_probe import (
    _synthesize_reaching_probe,
)
from guard_core.sync.detection_engine._redos_repeat_alphabet import (
    _has_large_bounded_repeat,
)
from guard_core.sync.detection_engine._redos_structural_prefilters import (
    _first_structural_safety_violation,
)
from guard_core.sync.detection_engine._redos_work_counter import (
    NO_POLL_COUNTER_SOURCE,
    POLL_COUNTER_SOURCE,
    POLL_UNIT_SECONDS,
    WORK_COUNTER_SOURCE,
    WORK_UNIT_SECONDS,
)

logger = masking_tracebacks(
    logging.getLogger("guard_core.sync.detection_engine.compiler")
)

_T = TypeVar("_T")

_DEFAULT_PATTERN_FLAGS = re.IGNORECASE | re.MULTILINE

_PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS = 2.0
_PATTERN_SAFETY_PROBE_PER_STRING_THRESHOLD_SECONDS = 0.05


def _pattern_safety_probe_child_script(counter_source: str) -> str:
    return (
        "import json, re, sys, time\n"
        "pattern, test_strings, threshold, flags, cpu_limit, heartbeat = json.loads(\n"
        "    sys.stdin.read())\n"
        + CPU_LIMIT_PRELUDE
        + ENGINE_NORMALIZER_SOURCE
        + counter_source
        + "arm()\n"
        "try:\n"
        "    compiled = re.compile(pattern, flags)\n"
        "except Exception as exc:\n"
        "    disarm()\n"
        "    print(json.dumps({'safe': False, "
        "'reason': f'Pattern validation failed: {exc}'}))\n"
        "    raise SystemExit(0)\n"
        "counter = build_work_counter()\n"
        "for test_str in test_strings:\n"
        "    if counter is not None:\n"
        f"        elapsed = counter(compiled, test_str) * {WORK_UNIT_SECONDS!r}\n"
        "    else:\n"
        "        start = time.process_time()\n"
        "        compiled.search(test_str)\n"
        "        elapsed = time.process_time() - start\n"
        "    if elapsed > threshold:\n"
        "        reason = "
        "f'Pattern timed out on test string of length {len(test_str)}'\n"
        "        disarm()\n"
        "        print(json.dumps({'safe': False, 'reason': reason}))\n"
        "        raise SystemExit(0)\n"
        "disarm()\n"
        "print(json.dumps({'safe': True, 'reason': 'Pattern appears safe'}))\n"
    )


_PATTERN_SAFETY_PROBE_CHILD_SCRIPT = _pattern_safety_probe_child_script(
    WORK_COUNTER_SOURCE
)


def _run_pattern_safety_probe_subprocess(
    pattern: str, test_strings: list[str], flags: int
) -> tuple[bool, str]:
    payload = json.dumps(
        [
            pattern,
            test_strings,
            _PATTERN_SAFETY_PROBE_PER_STRING_THRESHOLD_SECONDS,
            flags,
            _PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS,
            HEARTBEAT_CPU_SECONDS,
        ]
    )
    try:
        completed = run_limited_child(
            _PATTERN_SAFETY_PROBE_CHILD_SCRIPT,
            payload,
            _PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS,
        )
    except Exception as e:
        return (
            False,
            f"Pattern validation probe failed to run: {redacted_exception_text(e)}",
        )
    if completed is None or killed_by_cpu_limit(completed):
        return (
            False,
            "Pattern validation probe exceeded the "
            f"{_PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS}s killable-subprocess timeout",
        )

    if completed.returncode != 0 or not completed.stdout.strip():
        return (
            False,
            f"Pattern validation probe failed: {completed.stderr.strip()[:200]}",
        )

    try:
        result = json.loads(completed.stdout.strip())
        return bool(result["safe"]), str(result["reason"])
    except (json.JSONDecodeError, KeyError, TypeError) as e:
        return (
            False,
            f"Pattern validation probe returned malformed output: "
            f"{redacted_exception_text(e)}",
        )


_REACH_PROBE_SIZES = (4000, 8000, 16000, 32000)
_REACH_VERDICT_PROBE_SIZES = _REACH_PROBE_SIZES[-2:]
_REACH_PROBE_BUDGET_SECONDS = 0.05
_REFERENCE_SCAN_PATTERN = (
    r"(?i)/[0-9]*\s*(?:OR|AND|UNION|SELECT|INSERT|DELETE|DROP|CONCAT|CHAR|UPDATE)\b"
)
_REFERENCE_SCAN_PROBE_LENGTH = 32000
_REFERENCE_SCAN_SECONDS = 0.00229
_LOAD_FACTOR_FLOOR = 0.25
_LOAD_FACTOR_CEILING = 8.0
_REACH_PROBE_NOISE_FLOOR_SECONDS = 0.001
_REACH_PROBE_SAMPLE_COUNT = 5
_REACH_PROBE_LARGE_SAMPLE_SECONDS = 0.2
# Where the host counts signal polls instead of instructions, the count decides while
# the load-normalized CPU time stays within this multiple of it and within this
# multiple of the budget: the count does not move with the load, and dispatch-bound
# work reads about one to two times its count on a loaded host. Work the count cannot
# see (a scan inside one opcode) reads far above it, and then the CPU time decides.
# The budget multiple is 1.0: a row whose load-normalized CPU time is over the budget
# is refused whatever its count reads, as at v4.4.0, and the count only adds refusals.
# The worst load-normalized best sample of any safe row (the v440 CDATA row at cap
# 10000) reads 0.98 of the budget on Python 3.10 in a 24-loop cell and 0.97 on 3.14
# idle (WP361, WP362, python:3.x-slim), so 1.0 keeps 2 percent of margin, the margin
# v4.4.0's CPU-time verdict had. Any larger multiple accepts a row v4.4.0 refused.
_POLL_DECIDES_WITHIN_CPU_RATIO = 3.0
_POLL_DECIDES_WITHIN_BUDGET_RATIO = 1.0
# The verdict forces the growth ratio to 1.0 while the 16000-char minimum
# sample stays under the noise floor, so one sample decides such probes and
# they cannot read over budget; at or above the trigger the full sample
# count is taken, which is also where host noise matters most.
_REACH_PROBE_FULL_SAMPLE_TRIGGER_SECONDS = _REACH_PROBE_NOISE_FLOOR_SECONDS
_PATTERN_SAFETY_DEFAULT_CAP = 262144
# Probe families multiply (pair sites x strays x prefixes x flood variants),
# and timing every set is wall-clock the verdict deadline cannot cover. A
# stride sample keeps every family and site represented while bounding the
# timed work; the cap only engages when the enumeration explodes.
_MAX_TIMED_PROBE_SETS = 512
# Probe sets built while looking for the unique ones stay in memory up to this many
# characters; later ones are built again when they are timed.
_KEPT_PROBE_SET_CHARACTERS = 1_000_000
# Sample times are normalized by a host load factor, and so is the budget:
# measuring a genuinely quadratic pattern costs seconds of CPU per probe set, and
# a slower core needs proportionally more CPU seconds for the same work. The
# budget counts the children's own CPU time (never the wall clock, which a loaded
# host's run queue inflates), scaled by the measured load factor, floored at the
# idle-host behavior and ceiled to stay inside the per-test wall budget. The same
# CPU budget (the parent thread's own CPU time) bounds the parent's construction of
# the probes, with the ceiling as a wall backstop.
_REACH_PROBE_DEADLINE_SCALE_CEILING_SECONDS = 240.0
_REFERENCE_LOAD_PROBE_TIMEOUT_SECONDS = 5.0

_REFERENCE_LOAD_CHILD_SCRIPT = (
    "import json, re, sys, time\n"
    "json.loads(sys.stdin.read())\n"
    f"reference_compiled = re.compile({_REFERENCE_SCAN_PATTERN!r})\n"
    f"reference_probe = '/' + '0' * {_REFERENCE_SCAN_PROBE_LENGTH}\n"
    "reference_times = []\n"
    f"for _ in range({_REACH_PROBE_SAMPLE_COUNT}):\n"
    "    start = time.process_time()\n"
    "    reference_compiled.search(reference_probe)\n"
    "    reference_times.append(time.process_time() - start)\n"
    "print(json.dumps({'reference': min(reference_times)}))\n"
)


def _reach_probe_timing_child_script(
    counter_source: str, poll_source: str = NO_POLL_COUNTER_SOURCE
) -> str:
    return (
        "import json, re, sys, time\n"
        "pattern, probes, samples, cpu_limit, flags, trigger, heartbeat = json.loads(\n"
        "    sys.stdin.read())\n"
        + CPU_LIMIT_PRELUDE
        + ENGINE_NORMALIZER_SOURCE
        + counter_source
        + poll_source
        + "arm()\n"
        "try:\n"
        "    compiled = re.compile(pattern, flags)\n"
        "except Exception as exc:\n"
        "    disarm()\n"
        "    print(json.dumps({'error': str(exc)}))\n"
        "    raise SystemExit(0)\n"
        "counter = build_work_counter()\n"
        "if counter is not None:\n"
        f"    results = [[counter(compiled, probe) * {WORK_UNIT_SECONDS!r}] "
        "for probe in probes]\n"
        "    disarm()\n"
        "    print(json.dumps({'results': results, "
        f"'reference': {_REFERENCE_SCAN_SECONDS!r}, "
        "'cpu': time.process_time()}))\n"
        "    raise SystemExit(0)\n"
        "disarm()\n"
        f"reference_compiled = re.compile({_REFERENCE_SCAN_PATTERN!r})\n"
        f"reference_probe = '/' + '0' * {_REFERENCE_SCAN_PROBE_LENGTH}\n"
        "reference_times = []\n"
        "for _ in range(samples):\n"
        "    start = time.process_time()\n"
        "    reference_compiled.search(reference_probe)\n"
        "    reference_times.append(time.process_time() - start)\n"
        "resume(max(cpu_limit - time.process_time(), 0.001))\n"
        "poller = build_poll_counter()\n"
        "load_factor = 1.0\n"
        "if poller is not None:\n"
        "    load_factor = min(max(min(reference_times) / "
        f"{_REFERENCE_SCAN_SECONDS!r}, {_LOAD_FACTOR_FLOOR!r}), "
        f"{_LOAD_FACTOR_CEILING!r})\n"
        "def pick(measured, work):\n"
        f"    if measured <= {_POLL_DECIDES_WITHIN_CPU_RATIO!r} * work and "
        f"measured <= {_POLL_DECIDES_WITHIN_BUDGET_RATIO!r} * "
        f"{_REACH_PROBE_BUDGET_SECONDS!r}:\n"
        "        return work\n"
        "    return max(measured, work)\n"
        "results = []\n"
        "for probe in probes:\n"
        "    work = 0.0 if poller is None else "
        f"poller(compiled, probe) * {POLL_UNIT_SECONDS!r}\n"
        f"    if work > {_REACH_PROBE_BUDGET_SECONDS!r}:\n"
        "        results.append([work])\n"
        "        continue\n"
        "    start = time.process_time()\n"
        "    compiled.search(probe)\n"
        "    probe_times = [time.process_time() - start]\n"
        "    if probe_times[0] >= trigger:\n"
        "        for _ in range(samples - 1):\n"
        "            start = time.process_time()\n"
        "            compiled.search(probe)\n"
        "            probe_times.append(time.process_time() - start)\n"
        f"            if probe_times[-1] > {_REACH_PROBE_LARGE_SAMPLE_SECONDS}:\n"
        "                break\n"
        "    probe_times = [pick(t / load_factor, work) for t in probe_times]\n"
        "    probe_times.sort()\n"
        "    results.append(probe_times)\n"
        "disarm()\n"
        "print(json.dumps({'results': results, 'reference': "
        f"{_REFERENCE_SCAN_SECONDS!r} if poller is not None else min(reference_times), "
        "'cpu': time.process_time()}))\n"
    )


_REACH_PROBE_TIMING_CHILD_SCRIPT = _reach_probe_timing_child_script(
    WORK_COUNTER_SOURCE, POLL_COUNTER_SOURCE
)


@dataclass(frozen=True, slots=True)
class ReachProbeTiming:
    samples_by_size: list[list[float]]
    load_factor: float
    cpu_seconds: float = 0.0


def _load_factor(reference_seconds: float) -> float:
    raw = reference_seconds / _REFERENCE_SCAN_SECONDS
    return min(max(raw, _LOAD_FACTOR_FLOOR), _LOAD_FACTOR_CEILING)


def _measure_host_load_factor() -> float:
    try:
        completed = subprocess.run(
            [sys.executable, "-S", "-I", "-c", _REFERENCE_LOAD_CHILD_SCRIPT],
            input=json.dumps([]),
            capture_output=True,
            text=True,
            timeout=_REFERENCE_LOAD_PROBE_TIMEOUT_SECONDS,
        )
    except Exception:
        return 1.0
    try:
        result = json.loads(completed.stdout.strip())
        return _load_factor(float(result["reference"]))
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return 1.0


def _scaled_probe_deadline_seconds(load_factor: float) -> float:
    return min(
        _REACH_PROBE_COMBINED_TIMEOUT_SECONDS * max(load_factor, 1.0),
        _REACH_PROBE_DEADLINE_SCALE_CEILING_SECONDS,
    )


def _parse_reach_probe_child_output(stdout: str) -> ReachProbeTiming | None:
    decoded = _decode_reach_timing(stdout)
    if decoded is None:
        return None
    rows, reference = decoded
    cpu = json.loads(stdout.strip()).get("cpu")
    if not _valid_sample(cpu):
        return None
    return ReachProbeTiming(rows, _load_factor(reference), float(cpu))


_REACH_PROBE_CHILD_START_ALLOWANCE_SECONDS = 0.5
_REACH_PROBE_CHILD_TIMEOUT_SECONDS = (
    _PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS + _REACH_PROBE_CHILD_START_ALLOWANCE_SECONDS
)
_REACH_PROBE_COMBINED_TIMEOUT_SECONDS = (
    _PATTERN_SAFETY_PROBE_TIMEOUT_SECONDS
    * len(_REACH_PROBE_SIZES)
    * _REACH_PROBE_SAMPLE_COUNT
)


def _remaining_budget(deadline: float) -> float:
    return deadline - time.thread_time()


def _scaled_child_limit(default_limit: float, budget: ReachProbeCpuBudget) -> float:
    # The budget is scaled by the host load factor because a slower core (an
    # efficiency core takes about 2.4 times longer for the same work) needs
    # proportionally more CPU seconds; one child's CPU limit is the same kind of CPU
    # seconds, so it follows the factor and never goes below the idle-host default.
    return default_limit * max(budget.load_factor, 1.0)


def _clipped_timeout(default_timeout: float, remaining_seconds: float) -> float:
    return min(default_timeout, remaining_seconds)


def _run_reach_probe_child(
    pattern: str,
    probes: list[str],
    budget: ReachProbeCpuBudget,
    cpu_limit: float,
    flags: int,
) -> ReachProbeTiming | None:
    payload = json.dumps(
        [
            pattern,
            probes,
            _REACH_PROBE_SAMPLE_COUNT,
            cpu_limit,
            flags,
            _REACH_PROBE_FULL_SAMPLE_TRIGGER_SECONDS,
            HEARTBEAT_CPU_SECONDS,
        ]
    )
    try:
        result = run_limited_child(_REACH_PROBE_TIMING_CHILD_SCRIPT, payload, cpu_limit)
    except Exception:
        return None
    if result is None or result.returncode != 0 or not result.stdout.strip():
        return None
    timing = _parse_reach_probe_child_output(result.stdout)
    if timing is not None:
        budget.charge(timing.cpu_seconds)
    return timing


def _time_reach_probes_subprocess(
    pattern: str,
    probes: list[str],
    budget: ReachProbeCpuBudget,
    flags: int = _DEFAULT_PATTERN_FLAGS,
) -> ReachProbeTiming | None:
    cpu_limit = _clipped_timeout(
        _scaled_child_limit(_REACH_PROBE_COMBINED_TIMEOUT_SECONDS, budget),
        budget.remaining_seconds,
    )
    if cpu_limit <= 0:
        return None
    return _run_reach_probe_child(pattern, probes, budget, cpu_limit, flags)


def _time_single_reach_probe_subprocess(
    pattern: str,
    probe: str,
    budget: ReachProbeCpuBudget,
    flags: int = _DEFAULT_PATTERN_FLAGS,
) -> ReachProbeTiming | None:
    cpu_limit = _clipped_timeout(
        _scaled_child_limit(_REACH_PROBE_CHILD_TIMEOUT_SECONDS, budget),
        budget.remaining_seconds,
    )
    if cpu_limit <= 0:
        return None
    return _run_reach_probe_child(pattern, [probe], budget, cpu_limit, flags)


def _time_reach_probes_ascending(
    pattern: str,
    probes: list[str],
    budget: ReachProbeCpuBudget,
    flags: int = _DEFAULT_PATTERN_FLAGS,
) -> ReachProbeTiming | None:
    samples_by_size: list[list[float]] = []
    load_factor = _LOAD_FACTOR_CEILING
    for probe in probes:
        timing = _time_single_reach_probe_subprocess(pattern, probe, budget, flags)
        if timing is None:
            return None
        samples_by_size.extend(timing.samples_by_size)
        load_factor = min(load_factor, timing.load_factor)
    return ReachProbeTiming(samples_by_size, load_factor)


def _median(samples: list[float]) -> float:
    return samples[len(samples) // 2]


def _measured_at_cap_verdict(
    samples_by_size: list[list[float]], load_factor: float
) -> tuple[bool, float, float, float, float]:
    median_cap = _median(samples_by_size[-1]) / load_factor
    min_half = samples_by_size[-2][0] / load_factor
    min_cap = samples_by_size[-1][0] / load_factor
    ratio = (
        max(min_cap / min_half, 1.0)
        if min_half > _REACH_PROBE_NOISE_FLOOR_SECONDS
        else 1.0
    )
    return min_cap > _REACH_PROBE_BUDGET_SECONDS, min_cap, ratio, min_cap, median_cap


def _reach_probe_verdict_from_samples(
    samples_by_size: list[list[float]], cap: int, load_factor: float = 1.0
) -> tuple[bool, float, float, float, float]:
    if cap < _REACH_PROBE_SIZES[3]:
        return _measured_at_cap_verdict(samples_by_size, load_factor)
    median_32 = _median(samples_by_size[-1]) / load_factor
    min_16 = samples_by_size[-2][0] / load_factor
    min_32 = samples_by_size[-1][0] / load_factor
    ratio = (
        max(min_32 / min_16, 1.0) if min_16 > _REACH_PROBE_NOISE_FLOOR_SECONDS else 1.0
    )
    doublings = math.log2(max(cap, 1) / _REACH_PROBE_SIZES[3])
    extrapolated = min_32 * (ratio**doublings) if ratio > 0 else min_32
    over_budget = extrapolated > _REACH_PROBE_BUDGET_SECONDS
    return over_budget, extrapolated, ratio, min_32, median_32


def _reach_probe_cost_reason(
    structural_violation: str | None,
    extrapolated: float,
    ratio: float,
    cap: int,
    min_32: float,
    median_32: float,
    load_factor: float = 1.0,
) -> str:
    if structural_violation is not None:
        return structural_violation
    measured_size = min(cap, _REACH_PROBE_SIZES[3])
    cost_kind = "measured" if cap < _REACH_PROBE_SIZES[3] else "extrapolated"
    return (
        f"Pattern {cost_kind} CPU cost at cap ({cap} chars) is {extrapolated:.3f}s, "
        f"exceeding the {_REACH_PROBE_BUDGET_SECONDS}s safety budget "
        f"(growth ratio {ratio:.2f}x per doubling, CPU time at {measured_size} chars: "
        f"min {min_32:.4f}s, median {median_32:.4f}s over "
        f"{_REACH_PROBE_SAMPLE_COUNT} runs, normalized by host load factor "
        f"{load_factor:.2f})"
    )


def _reach_probe_unreachable_reason(structural_violation: str | None) -> str:
    if structural_violation is not None:
        return structural_violation
    return (
        "Pattern validation probe could not construct a test string that "
        "reaches every quantified region of this pattern; rejecting rather "
        "than certifying safety on an unreachable probe"
    )


def _log_structural_disagreement(
    pattern: str,
    structural_violation: str,
    cap: int,
    reason: str,
    redaction_names: _SensitiveNameSets | None = None,
) -> None:
    from guard_core.sync._utils.detection_scan import _redact_pattern_source

    logger.warning(
        "guard_core pattern safety: structural rule flagged %r (%s) but %s; accepting",
        _redact_pattern_source(pattern, redaction_names),
        structural_violation,
        reason,
    )


def _reach_probe_timing_strategy(
    structural_violation: str | None, bounded_repeat_risk: bool = False
) -> Callable[[str, list[str], ReachProbeCpuBudget, int], ReachProbeTiming | None]:
    if structural_violation is not None or bounded_repeat_risk:
        return _time_reach_probes_ascending
    return _time_reach_probes_subprocess


def _reach_probe_sizes_for_strategy(
    structural_violation: str | None, bounded_repeat_risk: bool, cap: int
) -> tuple[int, ...]:
    if cap < _REACH_PROBE_SIZES[3]:
        return (max(cap // 2, 1), max(cap, 1))
    if structural_violation is not None or bounded_repeat_risk:
        return _REACH_PROBE_SIZES
    return _REACH_VERDICT_PROBE_SIZES


def _unique_probe_set_positions(
    builders: list[Callable[[int], str]], probe_sizes: tuple[int, ...]
) -> tuple[list[int], dict[int, tuple[str, ...]]]:
    seen: set[bytes] = set()
    positions: list[int] = []
    kept: dict[int, tuple[str, ...]] = {}
    kept_characters = 0
    for position, builder in enumerate(builders):
        probes = tuple(builder(size) for size in probe_sizes)
        digest = _probe_set_digest(probes)
        if digest in seen:
            continue
        seen.add(digest)
        positions.append(position)
        characters = sum(map(len, probes))
        if kept_characters + characters <= _KEPT_PROBE_SET_CHARACTERS:
            kept[position] = probes
            kept_characters += characters
    return positions, kept


def _stride_sampled_probe_sets(probe_sets: list[_T], cap: int) -> list[_T]:
    total = len(probe_sets)
    if total <= cap:
        return probe_sets
    stride = math.ceil(total / cap)
    sampled = probe_sets[::stride]
    logger.debug(
        "guard_core pattern safety: timing %d of %d unique probe sets "
        "(stride %d) to fit the validation deadline",
        len(sampled),
        total,
        stride,
    )
    return sampled


def _direct_reach_probe_timings(
    pattern: str,
    probe_sets: Iterable[tuple[str, ...]],
    budget: ReachProbeCpuBudget,
    flags: int,
    time_probes: Callable[
        [str, list[str], ReachProbeCpuBudget, int], ReachProbeTiming | None
    ],
) -> Iterator[tuple[tuple[str, ...], list[list[float]] | None, float]]:
    for probes in probe_sets:
        timing = time_probes(pattern, list(probes), budget, flags)
        validated = _valid_timing_rows(timing, len(probes))
        if validated is None:
            yield probes, None, 1.0
        else:
            yield probes, *validated


def _timed_probe_results(
    pattern: str,
    builders: list[Callable[[int], str]],
    cap: int,
    budget: ReachProbeCpuBudget,
    flags: int,
    structural_violation: str | None,
    bounded_repeat_risk: bool,
) -> Iterator[tuple[tuple[str, ...], list[list[float]] | None, float]]:
    time_probes = _reach_probe_timing_strategy(
        structural_violation, bounded_repeat_risk
    )
    probe_sizes = _reach_probe_sizes_for_strategy(
        structural_violation, bounded_repeat_risk, cap
    )
    unique_positions, kept_probe_sets = _unique_probe_set_positions(
        builders, probe_sizes
    )
    sampled_positions = _stride_sampled_probe_sets(
        unique_positions, _MAX_TIMED_PROBE_SETS
    )
    probe_sets = (
        kept_probe_sets.get(position)
        or tuple(builders[position](size) for size in probe_sizes)
        for position in sampled_positions
    )
    if (
        structural_violation is None
        and not bounded_repeat_risk
        and len(builders) >= _REACH_PROBE_BATCH_SIZE
    ):
        return _batched_reach_probe_timings(
            pattern,
            probe_sets,
            budget,
            flags,
            time_probes,
        )
    return _direct_reach_probe_timings(
        pattern,
        probe_sets,
        budget,
        flags,
        time_probes,
    )


def _retry_reach_probe_timing(
    pattern: str,
    probes: tuple[str, ...],
    budget: ReachProbeCpuBudget,
    flags: int,
    time_probes: Callable[
        [str, list[str], ReachProbeCpuBudget, int], ReachProbeTiming | None
    ],
) -> ReachProbeTiming | None:
    validated = _valid_timing_rows(
        time_probes(pattern, list(probes), budget, flags), len(probes)
    )
    return None if validated is None else ReachProbeTiming(*validated)


def _first_over_budget_reason(
    pattern: str,
    builders: list[Callable[[int], str]],
    cap: int,
    structural_violation: str | None,
    budget: ReachProbeCpuBudget,
    flags: int = _DEFAULT_PATTERN_FLAGS,
    bounded_repeat_risk: bool = False,
) -> str | None:
    time_probes = _reach_probe_timing_strategy(
        structural_violation, bounded_repeat_risk
    )
    timed_probe_results = _timed_probe_results(
        pattern,
        builders,
        cap,
        budget,
        flags,
        structural_violation,
        bounded_repeat_risk,
    )
    for probes, sample_rows, load_factor in timed_probe_results:
        timing = (
            None if sample_rows is None else ReachProbeTiming(sample_rows, load_factor)
        )
        if timing is None:
            return TransientReason(
                structural_violation
                or "Pattern validation probe exceeded the killable-subprocess "
                "timeout while measuring reach-probe cost at scale"
            )
        over, extrapolated, ratio, min_32, median_32 = (
            _reach_probe_verdict_from_samples(
                timing.samples_by_size, cap, timing.load_factor
            )
        )
        if over and budget.remaining_seconds > 0:
            retry = _retry_reach_probe_timing(
                pattern, probes, budget, flags, time_probes
            )
            if retry is not None:
                timing = retry
                over, extrapolated, ratio, min_32, median_32 = (
                    _reach_probe_verdict_from_samples(
                        timing.samples_by_size, cap, timing.load_factor
                    )
                )
        if over:
            return _reach_probe_cost_reason(
                structural_violation,
                extrapolated,
                ratio,
                cap,
                min_32,
                median_32,
                timing.load_factor,
            )
    return None


class TransientReason(str):
    """A reject reason caused by the host, never by the pattern: not cacheable."""


def _construction_exhausted(deadline: float, wall_backstop: float) -> bool:
    return time.monotonic() >= wall_backstop or _remaining_budget(deadline) <= 0


def _reach_probe_cost_verdict(
    pattern: str,
    max_content_length: int | None,
    flags: int = _DEFAULT_PATTERN_FLAGS,
    redaction_names: _SensitiveNameSets | None = None,
) -> tuple[bool, str]:
    host_load_factor = _measure_host_load_factor()
    scaled_seconds = _scaled_probe_deadline_seconds(host_load_factor)
    deadline = time.thread_time() + scaled_seconds
    wall_backstop = time.monotonic() + _REACH_PROBE_DEADLINE_SCALE_CEILING_SECONDS
    budget = ReachProbeCpuBudget(scaled_seconds, host_load_factor)
    cap = max_content_length if max_content_length else _PATTERN_SAFETY_DEFAULT_CAP
    structural_violation = _first_structural_safety_violation(pattern)
    bounded_repeat_risk = _has_large_bounded_repeat(pattern, flags)
    if _synthesize_reaching_probe(pattern) is None:
        return False, _reach_probe_unreachable_reason(structural_violation)

    try:
        builders = _reach_probe_candidate_builders(pattern, flags, deadline)
    except TimeoutError as exc:
        return False, TransientReason(structural_violation or str(exc))
    if _construction_exhausted(deadline, wall_backstop):
        return False, TransientReason(
            "Pattern validation probe construction exceeded its deadline"
        )
    if not builders:
        if structural_violation is not None:
            _log_structural_disagreement(
                pattern,
                structural_violation,
                cap,
                "no repeatable adversarial trigger could be extracted to time",
                redaction_names,
            )
        return True, "Pattern appears safe"

    over_budget_reason = _first_over_budget_reason(
        pattern,
        builders,
        cap,
        structural_violation,
        budget,
        flags,
        bounded_repeat_risk,
    )
    if over_budget_reason is not None:
        return False, over_budget_reason

    if structural_violation is not None:
        _log_structural_disagreement(
            pattern,
            structural_violation,
            cap,
            f"the timed reach-probe measured it under budget and linear at cap {cap}",
            redaction_names,
        )
    return True, "Pattern appears safe"
