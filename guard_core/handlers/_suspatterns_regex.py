import asyncio
import concurrent.futures
import contextlib
import logging
import re
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING

from guard_core._utils._scan_outcomes import (
    SCAN_OUTCOME_QUEUE_WAIT,
    SCAN_OUTCOME_RUN_TIMEOUT,
    ScanBudgetSpent,
)
from guard_core._utils.compiler_finditer import (
    _compiler_finditer,
    _inline_run_was_late,
)
from guard_core._utils.detection_scan import (
    _EVENT_LOOP_SLICE_SECONDS,
    _MULTIPART_FILE_CONTENT_CONTEXT,
    _SCAN_TIME_BUDGET_EXHAUSTED_PATTERN,
    _charge_inline_cpu,
    _close_cpu_pass,
    _joined_remainder_scan,
    _open_cpu_pass,
    _record_scan_time,
    _redact_pattern_source,
    _restart_inline_cpu,
    _scan_slice_start,
    _scan_time_budget_exhausted,
    _scan_time_budget_exhausted_threat,
    _scan_time_cap,
    _suspended,
    _timed_in_worker,
    _warn_scan_time_cap_reached_once,
)
from guard_core._utils.log_privacy import log_ip
from guard_core._utils.logging_utils import _sanitize_for_reporting
from guard_core._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core.detection_engine.binary_prefix import (
    BinaryPrefix,
    build_binary_prefix,
    match_has_text_neighbourhood,
    match_is_binary_dense,
)
from guard_core.detection_engine.compiler import (
    RegexQueueWaitExpired,
    _await_regex_future,
    _yield_to_event_loop,
    no_regex_worker_time,
    report_scan_success,
    report_scan_timeout,
    shared_regex_executor,
    submit_to_regex_executor,
    wall_backstop,
)
from guard_core.exceptions import PatternScanError
from guard_core.handlers._suspatterns_applicable import (
    HTTP_SPLIT_ANY_NAME,
    HTTP_SPLIT_FILE_CONTENT,
    HTTP_SPLIT_LISTED_NAMES,
    HTTP_SPLIT_NO_ROWS,
    RawViewOnly,
    _applicable_patterns,
    _tail_was_skipped,
)
from guard_core.handlers._suspatterns_applicable import (
    _pattern_excluded_from_view as _pattern_excluded_from_view,
)
from guard_core.handlers._suspatterns_applicable import (
    _pattern_should_be_skipped as _pattern_should_be_skipped,
)
from guard_core.handlers._suspatterns_candidate_gates import (
    _CANDIDATE_REJECTION_VALIDATORS as _CANDIDATE_REJECTION_VALIDATORS,
)
from guard_core.handlers._suspatterns_candidate_gates import (
    _CONTEXT_SENSITIVE_ROW_SOURCES,
    _candidate_passes_the_route_gates,
)
from guard_core.handlers._suspatterns_enhanced import _SusPatternsEnhancedMixin
from guard_core.handlers._suspatterns_inline_matches import (
    _INLINE_FINDERS,
    compiled_unless_known_clean,
)
from guard_core.handlers._suspatterns_lazy_rows import (
    COMPILED_BUILTIN_PATTERNS as COMPILED_BUILTIN_PATTERNS,
)
from guard_core.handlers._suspatterns_lazy_rows import (
    PatternRow,
    PatternSource,
)
from guard_core.handlers._suspatterns_lazy_rows import _SourceRow as _SourceRow
from guard_core.handlers._suspatterns_literals import (
    fold_for_literals,
    rows_with_required_literal,
)
from guard_core.handlers._suspatterns_named_floor import (
    probe_lies_inside_a_declared_path_param,
)
from guard_core.handlers._suspatterns_pattern_table import NOISE_PRONE_PATTERN_SOURCES
from guard_core.handlers._suspatterns_registry import _SusPatternsRegistryMixin
from guard_core.handlers._suspatterns_sources import (
    _DEFAULT_COMPILER_TIMEOUT,
    _EMBEDDED_JSON_LEAF_CONTEXT_SUFFIX,
)
from guard_core.handlers._suspatterns_state import _DetectionState
from guard_core.handlers._suspatterns_weights import (
    _DECODE_BUDGET_EXHAUSTED_PATTERN as _DECODE_BUDGET_EXHAUSTED_PATTERN,
)
from guard_core.handlers._suspatterns_weights import (
    DETECTION_CATEGORY_WEIGHTS as DETECTION_CATEGORY_WEIGHTS,
)
from guard_core.handlers._suspatterns_weights import (
    DETECTION_PATTERN_WEIGHT_OVERRIDES as DETECTION_PATTERN_WEIGHT_OVERRIDES,
)
from guard_core.handlers._suspatterns_weights import (
    _decode_budget_exhausted_threat as _decode_budget_exhausted_threat,
)
from guard_core.handlers._suspatterns_weights import _resolve_pattern_weight
from guard_core.handlers._suspatterns_whole_value_rows import (
    rows_for_a_whole_value_pass,
)
from guard_core.handlers._suspatterns_windowed_finders import (
    _LITERAL_EXCLUDED_SOURCES,
    _WINDOWED_PATTERN_FINDERS,
)

if TYPE_CHECKING:
    from guard_core._utils.detection_scan import _HasScanConfig
    from guard_core.protocols.agent_protocol import JsonValue

logger = masking_tracebacks(logging.getLogger("guard_core.handlers.suspatterns"))


def _build_regex_threat(
    pattern: re.Pattern,
    match: re.Match,
    category: str,
    pattern_start: float,
    context: str = "unknown",
    binary_prefix: BinaryPrefix | None = None,
) -> dict[str, "JsonValue"] | None:
    if not _candidate_passes_the_route_gates(pattern, match, context):
        return None
    if probe_lies_inside_a_declared_path_param(
        pattern, match, context, category, _candidate_passes_the_route_gates
    ):
        return None
    # A match inside dense binary is noise unless its own neighbourhood is text:
    # binary padding around a command must not hide the command.
    if (
        pattern.pattern in NOISE_PRONE_PATTERN_SOURCES
        and match_is_binary_dense(binary_prefix, match)
        and not match_has_text_neighbourhood(binary_prefix, match)
    ):
        return None
    return {
        "type": "regex",
        "pattern": pattern.pattern,
        "match": _sanitize_for_reporting(match.group()),
        "position": match.start(),
        "execution_time": time.monotonic() - pattern_start,
        "category": category,
        "weight": _resolve_pattern_weight(pattern.pattern, category),
    }


def _scan_budget_spent(time_cap: float | None, rows_pending: bool = True) -> bool:
    return rows_pending and time_cap is not None and _scan_time_budget_exhausted()


def _pass_starts_spent(
    time_cap: float | None, rows: Sequence[object], skipped_tail: bool
) -> bool:
    return _scan_budget_spent(time_cap, bool(rows) or skipped_tail)


def _rows_left_unchecked(
    rows: Sequence[PatternRow], last_scanned: PatternSource | None
) -> bool:
    return bool(rows) and (last_scanned is None or rows[-1][0] is not last_scanned)


def _whole_value_rows_and_tail(
    rows: list[PatternRow], skipped_tail: bool
) -> tuple[list[PatternRow], bool]:
    kept = rows_for_a_whole_value_pass(rows, _CONTEXT_SENSITIVE_ROW_SOURCES)
    return kept, skipped_tail or _tail_was_skipped(rows, kept)


def _validator_context(context: str, normalized: str) -> str:
    if context.endswith(_EMBEDDED_JSON_LEAF_CONTEXT_SUFFIX):
        return f"{normalized}{_EMBEDDED_JSON_LEAF_CONTEXT_SUFFIX}"
    return normalized


# A judgment is about 40 opcodes, so the loops below check the slice once per this many
# of them and stay well inside the 2 ms slice: a dense row does not read the clock
# once per match.
_JUDGMENTS_PER_SLICE_CHECK = 256
_CANDIDATES_PER_SLICE_CHECK = 16
_SLOW_LAST_SEARCH = "slow_last_search"
_WALL_TIMEOUT = "wall_timeout"


class _RowScan:
    """A row's scan as its worker reports it. The worker appends matches in text
    order and wakes the caller through one future per caller wait (`wake`), set at
    most once per wait (`signalled`). The caller reads the list between waits."""

    def __init__(self) -> None:
        self.matches: list[re.Match] = []
        self.search_started: float | None = None
        self.slow = False
        self.cancelled = False
        self.signalled = False
        self.wake: concurrent.futures.Future[None] = concurrent.futures.Future()
        self.lock = threading.Lock()

    def notify_caller(self) -> None:
        """Wakes the caller's current wait: after each append, at the worker's start
        and when the row ends. A wait already woken takes no second wake."""
        with self.lock:
            if self.signalled:
                return
            self.signalled = True
            with contextlib.suppress(concurrent.futures.InvalidStateError):
                self.wake.set_result(None)

    def arm_wake(self) -> concurrent.futures.Future[None]:
        with self.lock:
            self.wake = concurrent.futures.Future()
            self.signalled = False
            return self.wake

    def end(self) -> None:
        """The caller has returned: the worker stops at its next search boundary and
        a wake to a caller that left is dropped, not raised."""
        with self.lock:
            self.cancelled = True
            self.wake.cancel()


def _scan_row_in_worker(
    pattern: re.Pattern, content: str, scan: _RowScan, timeout: float
) -> None:
    """Runs the per-candidate loop's next-start rule (441ad1fb :413-415, v4.4.0
    _suspatterns_regex.py:523-524) one search at a time. Stops at a slow search (a
    timeout, as v4.4.0's per-candidate wait), when the caller cancels, and once the
    search start passes the end of the text (an empty match there would repeat)."""
    scan.notify_caller()
    search_from = 0
    while not scan.cancelled and search_from <= len(content):
        scan.search_started = time.monotonic()
        mark = time.thread_time()
        match = pattern.search(content, search_from)
        scan.search_started = None
        if match is None:
            scan.slow = time.thread_time() - mark >= 0.9 * timeout
            return
        scan.matches.append(match)
        scan.notify_caller()
        start, end = match.span()
        search_from = end + 1 if end == start else end


def _row_wait_seconds(
    started: list[float],
    scan: _RowScan,
    timeout: float,
    backstop: float,
    queued_since: float,
) -> float:
    """The budget left to the row's current wait: the queue wait of the row before a
    worker starts, then the running search's wall backstop (441ad1fb's
    wall_backstop, compiler.py:141). A search that completes with a match is judged
    as a threat whatever its CPU, and one that completes without a match is a timeout
    only when its own CPU reached 0.9 x timeout, so the caller waits for it to end.
    A search that has not yet stamped its start gets the full budget; the caller
    re-checks once it wakes."""
    now = time.monotonic()
    if not started:
        return max(timeout - (now - queued_since), 0.0)
    if scan.search_started is None:
        return backstop
    return max(backstop - (now - scan.search_started), 0.0)


def _row_budget_spent(
    future: concurrent.futures.Future, started: list[float], wait: float
) -> bool:
    """True once the running search has used its wall backstop (``wait`` is the
    budget left to the row's wait), or the row never started within its queue wait
    (RegexQueueWaitExpired). The worker is then told to stop."""
    if wait > 0.0:
        return False
    if started:
        return True
    if future.cancel():
        raise RegexQueueWaitExpired()
    return False


async def _judge_row_while_it_runs(
    future: concurrent.futures.Future,
    started: list[float],
    scan: _RowScan,
    timeout: float,
    backstop: float,
    judge: Callable[[re.Match], "dict[str, JsonValue] | None"],
) -> tuple["dict[str, JsonValue] | None", str | None]:
    """The first accepted match in text order, judged as the worker appends it. The
    caller waits for the worker's next wake or for the running search's budget, never
    on a timer: a row that finishes in time is judged once, and a later slow search
    cannot cost an accepted candidate (its earlier matches are judged first)."""
    queued_since = time.monotonic()
    judged = 0
    slice_start, request_scoped = _pass_slice_start()
    time_cap = _scan_time_cap.get()
    while True:
        wake = scan.arm_wake()
        done = future.done()
        while judged < len(scan.matches):
            threat = judge(scan.matches[judged])
            if threat:
                scan.cancelled = True
                return threat, None
            judged += 1
            if not judged % _JUDGMENTS_PER_SLICE_CHECK:
                slice_start = await _yield_once_slice_elapsed(
                    slice_start, request_scoped
                )
            if time_cap is not None and _scan_time_budget_exhausted():
                raise ScanBudgetSpent
        if done:
            break
        wait = _row_wait_seconds(started, scan, timeout, backstop, queued_since)
        if _row_budget_spent(future, started, wait):
            scan.cancelled = True
            return None, _SLOW_LAST_SEARCH
        waiting = asyncio.wrap_future(wake)
        await asyncio.wait({waiting}, timeout=wait)
    future.result()
    return None, (_SLOW_LAST_SEARCH if scan.slow else None)


def _threat_after_timeout(
    threat: dict[str, "JsonValue"] | None,
    timeout_occurred: bool,
    pattern: PatternSource,
    category: str,
    pattern_start: float,
    timeouts: list[str],
) -> dict[str, "JsonValue"] | None:
    if not timeout_occurred:
        return threat
    timeouts.append(pattern.pattern)
    return threat or _build_timeout_threat(pattern, category, pattern_start)


def _build_timeout_threat(
    pattern: PatternSource, category: str, pattern_start: float
) -> dict[str, "JsonValue"]:
    return {
        "type": "pattern_timeout",
        "pattern": pattern.pattern,
        "match": "",
        "position": 0,
        "execution_time": time.monotonic() - pattern_start,
        "category": category,
        "weight": _resolve_pattern_weight(pattern.pattern, category),
    }


async def _first_accepted_regex_threat(
    matches: Iterator[re.Match],
    pattern: re.Pattern,
    category: str,
    pattern_start: float,
    context: str = "unknown",
    binary_prefix: BinaryPrefix | None = None,
) -> dict[str, "JsonValue"] | None:
    slice_start, request_scoped = _pass_slice_start()
    time_cap = _scan_time_cap.get()
    until_slice_check = _CANDIDATES_PER_SLICE_CHECK
    for match in matches:
        if threat := _build_regex_threat(
            pattern, match, category, pattern_start, context, binary_prefix
        ):
            return threat
        until_slice_check -= 1
        if not until_slice_check:
            until_slice_check = _CANDIDATES_PER_SLICE_CHECK
            slice_start = await _yield_once_slice_elapsed(slice_start, request_scoped)
        if time_cap is not None and _scan_time_budget_exhausted():
            raise ScanBudgetSpent
    return None


def _pass_slice_start() -> tuple[float, bool]:
    request_slice_start = _scan_slice_start.get()
    if request_slice_start is None:
        return time.monotonic(), False
    return request_slice_start, True


async def _yield_once_slice_elapsed(slice_start: float, request_scoped: bool) -> float:
    if time.monotonic() - slice_start < _EVENT_LOOP_SLICE_SECONDS:
        return slice_start
    _charge_inline_cpu()
    await _yield_to_event_loop()
    _restart_inline_cpu()
    slice_start = time.monotonic()
    if request_scoped:
        _scan_slice_start.set(slice_start)
    return slice_start


def _record_budget_exhaustion(
    ip_address: str,
    threats: list[dict],
    matched_patterns: list[str],
    timeouts: list[str],
    patterns: "_HasScanConfig | None" = None,
) -> None:
    budget_threat = _scan_time_budget_exhausted_threat(
        _resolve_pattern_weight(_SCAN_TIME_BUDGET_EXHAUSTED_PATTERN, "custom")
    )
    _warn_scan_time_cap_reached_once(ip_address, patterns)
    threats.append(budget_threat)
    matched_patterns.append(_SCAN_TIME_BUDGET_EXHAUSTED_PATTERN)
    timeouts.append(_SCAN_TIME_BUDGET_EXHAUSTED_PATTERN)


_URL_CARRYING_HEADERS = frozenset({"referer", "origin"})
_ANY_HEADER_NAME_CONTEXTS = frozenset({"header", "url_path"})


def _http_split_rule(
    normalized: str, context: str, url_decoded_view_only: bool | None
) -> str:
    if _joined_remainder_scan.get():
        # a joined remainder block holds one `Name: value` line per header or part,
        # so every line after the first would read as a header after a CRLF; the
        # units that carry a CR or LF are scanned on their own
        return HTTP_SPLIT_NO_ROWS
    if normalized not in _ANY_HEADER_NAME_CONTEXTS:
        if context.startswith(_MULTIPART_FILE_CONTENT_CONTEXT):
            return HTTP_SPLIT_FILE_CONTENT
        return HTTP_SPLIT_LISTED_NAMES
    # A GET form's multi-line text reaches the next request percent-encoded inside
    # a Referer or Origin URL, so their decoded view takes the listed names only
    # (a raw CR or LF in the value still takes any name).
    if (
        url_decoded_view_only is True
        and context.partition(":")[2].lower() in _URL_CARRYING_HEADERS
    ):
        return HTTP_SPLIT_LISTED_NAMES
    return HTTP_SPLIT_ANY_NAME


class _SusPatternsRegexMixin(_SusPatternsRegistryMixin, _SusPatternsEnhancedMixin):
    async def _check_regex_pattern(
        self,
        pattern: PatternSource,
        content: str,
        ip_address: str,
        pattern_start: float,
        category: str,
        *,
        state: _DetectionState | None = None,
        context: str = "unknown",
        binary_prefix: BinaryPrefix | None = None,
    ) -> tuple[dict | None, bool]:
        state = self._resolve_state(state)
        compiled = compiled_unless_known_clean(pattern, content)
        if compiled is None:
            return None, False
        pattern = compiled
        windowed_finder = _WINDOWED_PATTERN_FINDERS.get(pattern.pattern)
        if windowed_finder is not None:
            return await self._check_windowed_pattern(
                pattern,
                windowed_finder,
                content,
                pattern_start,
                category,
                context,
                binary_prefix,
            )

        timeout_occurred = False

        inline = _INLINE_FINDERS[pattern.pattern]
        if inline is not None and (found := inline(content, pattern)) is not None:
            threat = await _first_accepted_regex_threat(
                iter(found),
                pattern,
                category,
                pattern_start,
                context,
                binary_prefix,
            )
            return threat, timeout_occurred

        compiler = state.compiler

        if compiler:
            matches, outcome = await _compiler_finditer(
                compiler, pattern, category, content, pattern_start
            )
            if outcome == SCAN_OUTCOME_QUEUE_WAIT:
                raise no_regex_worker_time(compiler.default_timeout)
            if outcome == SCAN_OUTCOME_RUN_TIMEOUT:
                timeout_occurred = True
                logger.warning(
                    "Pattern timeout: "
                    f"{_redact_pattern_source(pattern.pattern, self)[:50]}..."
                )

            threat = await _first_accepted_regex_threat(
                iter(matches),
                pattern,
                category,
                pattern_start,
                context,
                binary_prefix,
            )
            if threat:
                return threat, timeout_occurred
        else:
            threat, timeout_occurred = await self._check_regex_pattern_with_retry(
                pattern,
                content,
                ip_address,
                pattern_start,
                category,
                context,
                binary_prefix,
            )
            if threat:
                return threat, timeout_occurred

        return None, timeout_occurred

    async def _check_windowed_pattern(
        self,
        pattern: re.Pattern,
        finder: Callable[[str], Iterator[re.Match]],
        content: str,
        pattern_start: float,
        category: str,
        context: str,
        binary_prefix: BinaryPrefix | None = None,
    ) -> tuple[dict | None, bool]:
        timeout = getattr(
            self._scan_config(), "detection_compiler_timeout", _DEFAULT_COMPILER_TIMEOUT
        )
        try:
            matches = list(finder(content))
        except Exception as e:
            logger.error(
                f"Error in windowed regex search for pattern "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}...: "
                f"{redacted_exception_text(e)}"
            )
            raise PatternScanError from e
        if not matches and _inline_run_was_late(timeout, pattern_start):
            logger.warning(
                "Pattern timeout: "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}..."
            )
            return None, True

        threat = await _first_accepted_regex_threat(
            iter(matches), pattern, category, pattern_start, context, binary_prefix
        )
        return threat, False

    async def _check_regex_pattern_with_retry(
        self,
        pattern: re.Pattern,
        content: str,
        ip_address: str,
        pattern_start: float,
        category: str,
        context: str = "unknown",
        binary_prefix: BinaryPrefix | None = None,
    ) -> tuple[dict | None, bool]:
        def judge(match: re.Match) -> dict | None:
            return _build_regex_threat(
                pattern, match, category, pattern_start, context, binary_prefix
            )

        threat, outcome = await self._matches_in_one_regex_call(
            pattern, content, ip_address, judge
        )
        if outcome == _WALL_TIMEOUT:
            return None, True
        if threat is None and outcome == _SLOW_LAST_SEARCH:
            logger.warning(
                "Pattern timeout: "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}..."
            )
            return None, True
        return threat, False

    async def _matches_in_one_regex_call(
        self,
        pattern: re.Pattern,
        content: str,
        ip_address: str,
        judge: Callable[[re.Match], dict | None],
    ) -> tuple[dict | None, str | None]:
        timeout = getattr(
            self._scan_config(), "detection_compiler_timeout", _DEFAULT_COMPILER_TIMEOUT
        )
        scan = _RowScan()
        worker_cpu: list[float] = []
        future, started = submit_to_regex_executor(
            _timed_in_worker(
                lambda: _scan_row_in_worker(pattern, content, scan, timeout), worker_cpu
            ),
            shared_regex_executor(),
        )
        future.add_done_callback(lambda _done: scan.notify_caller())
        try:
            threat, outcome = await _suspended(
                _judge_row_while_it_runs(
                    future, started, scan, timeout, wall_backstop(timeout), judge
                )
            )
            report_scan_success()
            _record_scan_time(sum(worker_cpu))
            return threat, outcome
        except RegexQueueWaitExpired as exc:
            report_scan_timeout()
            raise no_regex_worker_time(timeout) from exc
        except concurrent.futures.TimeoutError:
            _record_scan_time(timeout)
            logger.warning(
                f"Regex timeout exceeded for pattern: "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}... "
                f"Potential ReDoS attack blocked. IP: "
                f"{log_ip(ip_address, self._scan_config())}"
            )
            future.cancel()
            report_scan_timeout()
            return None, _WALL_TIMEOUT
        except Exception as e:
            logger.error(
                f"Error in regex search for pattern "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}...: "
                f"{redacted_exception_text(e)}"
            )
            raise PatternScanError from e
        finally:
            scan.end()

    async def _check_pattern_with_timeout(
        self,
        pattern: re.Pattern,
        content: str,
        ip_address: str,
        pattern_start: float,
        search_from: int = 0,
    ) -> tuple[re.Match | None, bool]:
        timeout = getattr(
            self._scan_config(), "detection_compiler_timeout", _DEFAULT_COMPILER_TIMEOUT
        )
        worker_cpu: list[float] = []
        future, started = submit_to_regex_executor(
            _timed_in_worker(lambda: pattern.search(content, search_from), worker_cpu),
            shared_regex_executor(),
        )
        try:
            match = await _suspended(
                _await_regex_future(future, started, timeout, wall_backstop(timeout))
            )
            report_scan_success()
            _record_scan_time(sum(worker_cpu))
            if match is None and sum(worker_cpu) >= 0.9 * timeout:
                logger.warning(
                    "Pattern timeout: "
                    f"{_redact_pattern_source(pattern.pattern, self)[:50]}..."
                )
                return None, True
            return match, False
        except RegexQueueWaitExpired as exc:
            report_scan_timeout()
            raise no_regex_worker_time(timeout) from exc
        except concurrent.futures.TimeoutError:
            _record_scan_time(timeout)
            logger.warning(
                f"Regex timeout exceeded for pattern: "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}... "
                f"Potential ReDoS attack blocked. IP: "
                f"{log_ip(ip_address, self._scan_config())}"
            )
            future.cancel()
            report_scan_timeout()
            return None, True
        except Exception as e:
            logger.error(
                f"Error in regex search for pattern "
                f"{_redact_pattern_source(pattern.pattern, self)[:50]}...: "
                f"{redacted_exception_text(e)}"
            )
            raise PatternScanError from e

    _KNOWN_CONTEXTS = frozenset(
        {"query_param", "header", "url_path", "request_body", "unknown"}
    )

    @staticmethod
    def _normalize_context(context: str | None) -> str:
        if context is None:
            return "unknown"
        normalized = context.split(":", 1)[0]
        if normalized not in _SusPatternsRegexMixin._KNOWN_CONTEXTS:
            return "unknown"
        return normalized

    async def _record_pass_metrics(
        self,
        state: _DetectionState,
        metric_rows: list[tuple[str, float, int, bool, bool]],
        correlation_id: str | None,
    ) -> None:
        if state.performance_monitor and metric_rows:
            await state.performance_monitor.record_metrics(
                metric_rows,
                agent_handler=self._events_agent_handler,
                correlation_id=correlation_id,
            )

    async def _check_regex_patterns(
        self,
        content: str,
        ip_address: str,
        correlation_id: str | None,
        context: str = "unknown",
        enabled_categories: set[str] | None = None,
        *,
        state: _DetectionState | None = None,
        raw_view_only: RawViewOnly = None,
        url_decoded_view_only: bool | None = None,
        nul_tail_rows: bool = False,
    ) -> tuple[list[dict], list[str], list[str]]:
        state = self._resolve_state(state)
        threats: list[dict] = []
        matched_patterns: list[str] = []
        timeouts: list[str] = []

        all_patterns = await self._rows_to_scan()
        normalized = self._normalize_context(context)
        validator_context = _validator_context(context, normalized)
        skip_filter = normalized in ("unknown", "request_body")
        performance_monitor = state.performance_monitor
        binary_prefix = build_binary_prefix(content)

        applicable_patterns, skipped_tail = _applicable_patterns(
            all_patterns,
            raw_view_only=raw_view_only,
            url_decoded_view_only=url_decoded_view_only,
            skip_filter=skip_filter,
            normalized_context=normalized,
            enabled_categories=enabled_categories,
            nul_tail_rows=nul_tail_rows,
            http_split_rule=_http_split_rule(
                normalized, context, url_decoded_view_only
            ),
        )

        applicable_patterns, skipped_tail = _whole_value_rows_and_tail(
            applicable_patterns, skipped_tail
        )
        time_cap = _scan_time_cap.get()
        if _pass_starts_spent(time_cap, applicable_patterns, skipped_tail):
            # A pass that starts with the budget spent must not charge the CPU of
            # folding its content for the literal prefilter (LEDGER 6.694).
            _record_budget_exhaustion(
                ip_address, threats, matched_patterns, timeouts, self
            )
            return threats, matched_patterns, timeouts
        slice_start, request_scoped = _pass_slice_start()
        mark_token = _open_cpu_pass()

        metric_rows: list[tuple[str, float, int, bool, bool]] = []
        content_length = len(content)

        pattern: PatternSource | None = None
        try:
            for pattern, _contexts, category in rows_with_required_literal(
                applicable_patterns,
                fold_for_literals(content),
                _LITERAL_EXCLUDED_SOURCES,
            ):
                if _scan_budget_spent(time_cap):
                    _record_budget_exhaustion(
                        ip_address, threats, matched_patterns, timeouts, self
                    )
                    break

                pattern_start = time.monotonic()

                scan_content = content
                try:
                    threat, timeout_occurred = await self._check_regex_pattern(
                        pattern,
                        scan_content,
                        ip_address,
                        pattern_start,
                        category,
                        state=state,
                        context=validator_context,
                        binary_prefix=binary_prefix,
                    )
                except ScanBudgetSpent:
                    _record_budget_exhaustion(
                        ip_address, threats, matched_patterns, timeouts, self
                    )
                    break

                slice_start = await _yield_once_slice_elapsed(
                    slice_start, request_scoped
                )

                threat = _threat_after_timeout(
                    threat, timeout_occurred, pattern, category, pattern_start, timeouts
                )

                if threat:
                    threats.append(threat)
                    matched_patterns.append(pattern.pattern)

                if performance_monitor:
                    metric_rows.append(
                        (
                            pattern.pattern,
                            time.monotonic() - pattern_start,
                            content_length,
                            bool(threat),
                            timeout_occurred,
                        )
                    )
            else:
                if _scan_budget_spent(
                    time_cap,
                    skipped_tail or _rows_left_unchecked(applicable_patterns, pattern),
                ):
                    _record_budget_exhaustion(
                        ip_address, threats, matched_patterns, timeouts, self
                    )

        finally:
            _close_cpu_pass(mark_token)

        await self._record_pass_metrics(state, metric_rows, correlation_id)

        return threats, matched_patterns, timeouts
