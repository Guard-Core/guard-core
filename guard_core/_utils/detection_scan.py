import contextvars
import logging
import re
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping
from contextlib import contextmanager
from types import MappingProxyType
from typing import TYPE_CHECKING, Protocol, TypeVar

from guard_core._utils._scan_outcomes import ScanBudgetSpent
from guard_core._utils.detection_config import (
    _DEFAULT_BINARY_MIN_RUN_LENGTH,
    _DEFAULT_MAX_JSON_DEPTH,
    _DEFAULT_MAX_SCAN_CHARS,
    _DEFAULT_MAX_SCAN_SECONDS,
    _DEFAULT_MAX_SCAN_VALUES,
    _categories_without,
)
from guard_core._utils.log_privacy import log_ip, log_match
from guard_core._utils.logging_utils import _log_at_level, _sanitize_for_reporting
from guard_core._utils.pattern_source_redaction import (
    _redact_pattern_source,
    _redacting_patterns,
)
from guard_core._utils.scan_config_scope import (
    ScanConfigScope,
    _request_scan_window,
    _scan_config_scope,
)
from guard_core._utils.scan_surface import note_scan_surface
from guard_core._utils.sensitive_names import (
    mask_name_shapes,
    masking_tracebacks,
    redacted_exception_text,
)
from guard_core._utils.threat_message import (
    _build_threat_message as _build_threat_message,
)
from guard_core._utils.threat_message import _build_threats_message
from guard_core._utils.user_agent_plan import (
    UserAgentVerdict,
    plan_set_of,
    user_agent_verdict,
)
from guard_core._utils.user_agent_syntax import MAX_HEADER_OCTETS
from guard_core.exceptions import BodyReadFailedError, PatternScanError

if TYPE_CHECKING:
    from guard_core.handlers.suspatterns_handler import SusPatternsManager
    from guard_core.models import SecurityConfig
    from guard_core.protocols.agent_protocol import JsonValue
    from guard_core.protocols.request_protocol import GuardRequest

logger = masking_tracebacks(logging.getLogger("guard_core"))

_T = TypeVar("_T")

_EventRequest = tuple["GuardRequest", frozenset[str], frozenset[str], frozenset[str]]

_scanned_value_count: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_scanned_value_count", default=0
)
_scan_value_cap: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_scan_value_cap", default=_DEFAULT_MAX_SCAN_VALUES
)
_scanned_char_count: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_scanned_char_count", default=0
)
_scan_char_cap: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_scan_char_cap", default=_DEFAULT_MAX_SCAN_CHARS
)
_scan_char_cap_warned: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_scan_char_cap_warned", default=False
)
_scan_time_cap_warned: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_scan_time_cap_warned", default=False
)
_json_depth_cap: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_json_depth_cap", default=_DEFAULT_MAX_JSON_DEPTH
)
_json_depth_warned: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_json_depth_warned", default=False
)
_binary_min_run: contextvars.ContextVar[int] = contextvars.ContextVar(
    "guard_core_detection_binary_min_run", default=_DEFAULT_BINARY_MIN_RUN_LENGTH
)
_joined_remainder_scan: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_joined_remainder_scan", default=False
)
_scan_time_cap: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "guard_core_detection_scan_time_cap", default=None
)
_scan_time_spent: contextvars.ContextVar[float] = contextvars.ContextVar(
    "guard_core_detection_scan_time_spent", default=0.0
)
_scan_cpu_mark: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "guard_core_detection_scan_cpu_mark", default=None
)
_scan_slice_start: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "guard_core_detection_scan_slice_start", default=None
)
_scan_request_scope: contextvars.ContextVar[
    tuple[frozenset[str], _EventRequest | None]
] = contextvars.ContextVar(
    "guard_core_detection_scan_request_scope", default=(frozenset(), None)
)


class _ScanSkips:
    """The values of one request whose scan the value or char budget skipped.

    ``categories`` and ``semantic_excluded`` describe the most recent skipped
    value, so the surface that owns the item can group it with the same
    detection settings it would have been scanned with.
    """

    __slots__ = ("categories", "count", "semantic_excluded")

    def __init__(self) -> None:
        self.count = 0
        self.categories: frozenset[str] | None = None
        self.semantic_excluded = False


_scan_skips: contextvars.ContextVar[_ScanSkips | None] = contextvars.ContextVar(
    "guard_core_detection_scan_skips", default=None
)
_whole_value_rows_only: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_whole_value_rows_only", default=False
)
_whole_value_path_rows_skipped: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_whole_value_path_rows_skipped", default=False
)
_inside_embedded_json: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "guard_core_detection_inside_embedded_json", default=False
)
_body_field_category_skips: contextvars.ContextVar[Mapping[str, frozenset[str]]] = (
    contextvars.ContextVar(
        "guard_core_detection_body_field_category_skips", default=MappingProxyType({})
    )
)
_semantic_excluded_headers: contextvars.ContextVar[frozenset[str]] = (
    contextvars.ContextVar(
        "guard_core_detection_semantic_excluded_headers", default=frozenset()
    )
)


@contextmanager
def _scan_value_budget(
    max_values: int,
    max_json_depth: int = _DEFAULT_MAX_JSON_DEPTH,
    max_scan_chars: int = _DEFAULT_MAX_SCAN_CHARS,
    binary_min_run_length: int = _DEFAULT_BINARY_MIN_RUN_LENGTH,
    max_scan_seconds: float = _DEFAULT_MAX_SCAN_SECONDS,
    semantic_excluded_headers: frozenset[str] = frozenset(),
    event_request: _EventRequest | None = None,
    body_field_category_skips: Mapping[str, frozenset[str]] | None = None,
    patterns: "SusPatternsManager | None" = None,
    config_scope: ScanConfigScope | None = None,
    scan_window: int | None = None,
) -> Iterator[None]:
    count_token = _scanned_value_count.set(0)
    cap_token = _scan_value_cap.set(max_values)
    char_count_token = _scanned_char_count.set(0)
    char_cap_token = _scan_char_cap.set(max_scan_chars)
    char_warned_token = _scan_char_cap_warned.set(False)
    depth_cap_token = _json_depth_cap.set(max_json_depth)
    depth_warned_token = _json_depth_warned.set(False)
    binary_run_token = _binary_min_run.set(binary_min_run_length)
    time_cap_token = _scan_time_cap.set(max_scan_seconds)
    time_spent_token = _scan_time_spent.set(0.0)
    time_warned_token = _scan_time_cap_warned.set(False)
    slice_token = _scan_slice_start.set(time.monotonic())
    scope_token = _scan_request_scope.set((semantic_excluded_headers, event_request))
    semantic_token = _semantic_excluded_headers.set(semantic_excluded_headers)
    skips_token = _scan_skips.set(_ScanSkips())
    body_field_token = _body_field_category_skips.set(body_field_category_skips or {})
    patterns_token = _redacting_patterns.set(patterns)
    config_scope_token = _scan_config_scope.set(config_scope)
    scan_window_token = _request_scan_window.set(scan_window)
    try:
        yield
    finally:
        _scanned_value_count.reset(count_token)
        _scan_value_cap.reset(cap_token)
        _scanned_char_count.reset(char_count_token)
        _scan_char_cap.reset(char_cap_token)
        _scan_char_cap_warned.reset(char_warned_token)
        _json_depth_cap.reset(depth_cap_token)
        _json_depth_warned.reset(depth_warned_token)
        _binary_min_run.reset(binary_run_token)
        _scan_time_cap.reset(time_cap_token)
        _scan_time_spent.reset(time_spent_token)
        _scan_time_cap_warned.reset(time_warned_token)
        _scan_slice_start.reset(slice_token)
        _scan_request_scope.reset(scope_token)
        _semantic_excluded_headers.reset(semantic_token)
        _scan_skips.reset(skips_token)
        _body_field_category_skips.reset(body_field_token)
        _redacting_patterns.reset(patterns_token)
        _scan_config_scope.reset(config_scope_token)
        _request_scan_window.reset(scan_window_token)


def _body_field_skipped_categories(name: str) -> frozenset[str] | None:
    # None: the field is scanned in every category. Fields excluded in every
    # category never get here (the walk drops them by name).
    return _body_field_category_skips.get().get(name.lower())


def _body_field_scan_categories(
    name: str, enabled_categories: set[str] | None
) -> set[str] | None:
    skipped = _body_field_skipped_categories(name)
    if skipped is None:
        return enabled_categories
    return _categories_without(enabled_categories, skipped)


def _binary_island_min_run_length() -> int:
    return _binary_min_run.get()


def _scan_time_remaining() -> float | None:
    cap = _scan_time_cap.get()
    return None if cap is None else cap - _scan_time_spent.get()


_SCAN_TIME_BUDGET_EXHAUSTED_PATTERN = "scan_time_budget_exhausted"
# The context of an uploaded file part's content, which the listed-header row skips.
_MULTIPART_FILE_CONTENT_CONTEXT = "request_body:multipart_file"
_EVENT_LOOP_SLICE_SECONDS = 0.002


def _scan_time_budget_exhausted_threat(weight: float) -> dict[str, "JsonValue"]:
    return {
        "type": "pattern_timeout",
        "pattern": _SCAN_TIME_BUDGET_EXHAUSTED_PATTERN,
        "match": "",
        "position": 0,
        "execution_time": 0.0,
        "category": "custom",
        "weight": weight,
    }


def _thread_cpu_seconds() -> float:
    return time.thread_time()


def _record_scan_time(elapsed: float) -> None:
    _scan_time_spent.set(_scan_time_spent.get() + elapsed)


def _charge_extraction_cpu(elapsed: float) -> None:
    if _scan_cpu_mark.get() is None:
        _record_scan_time(elapsed)


def _open_cpu_pass() -> contextvars.Token[float | None]:
    return _scan_cpu_mark.set(
        None if _scan_time_cap.get() is None else _thread_cpu_seconds()
    )


def _close_cpu_pass(token: contextvars.Token[float | None]) -> None:
    _charge_inline_cpu()
    _scan_cpu_mark.reset(token)


def _charge_inline_cpu() -> None:
    mark = _scan_cpu_mark.get()
    if mark is not None:
        now = _thread_cpu_seconds()
        _record_scan_time(now - mark)
        _scan_cpu_mark.set(now)


def _scan_cpu_reached(budget: float) -> bool:
    mark = _scan_cpu_mark.get()
    return mark is None or _thread_cpu_seconds() - mark >= budget


def _restart_inline_cpu() -> None:
    if _scan_cpu_mark.get() is not None:
        _scan_cpu_mark.set(_thread_cpu_seconds())


def _built_once_uncharged(build: Callable[[], _T]) -> _T:
    # A lazily built, process-wide cache entry is warm-up, not scan work.
    _charge_inline_cpu()
    try:
        return build()
    finally:
        _restart_inline_cpu()


async def _suspended(awaitable: Awaitable[_T]) -> _T:
    _charge_inline_cpu()
    try:
        return await awaitable
    finally:
        _restart_inline_cpu()


def _timed_in_worker(work: Callable[[], _T], cpu_sink: list[float]) -> Callable[[], _T]:
    def run() -> _T:
        start = _thread_cpu_seconds()
        try:
            return work()
        finally:
            cpu_sink.append(_thread_cpu_seconds() - start)

    return run


def _scan_time_budget_exhausted() -> bool:
    remaining = _scan_time_remaining()
    return remaining is not None and remaining <= 0.0


def _warn_scan_time_cap_reached_once(
    client_ip: str, patterns: "_HasScanConfig | None" = None
) -> None:
    if _scan_time_cap_warned.get():
        return
    _scan_time_cap_warned.set(True)
    logger.warning(
        "detection_max_scan_seconds (%s) reached for client %s; remaining "
        "patterns and request values are not scanned",
        _scan_time_cap.get(),
        log_ip(client_ip, _config_of(patterns)),
    )


class _HasScanConfig(Protocol):
    def _scan_config(self) -> "SecurityConfig | None": ...


def _config_of(patterns: "_HasScanConfig | None") -> "SecurityConfig | None":
    """The config of the app whose patterns manager a scan holds, for the log
    helpers; ``None`` without a manager (they then read the scan scope)."""
    return None if patterns is None else patterns._scan_config()


def _scanned_request_endpoint() -> str | None:
    event_request = _scan_request_scope.get()[1]
    if event_request is None:
        return None
    from guard_core._utils.request_logging import redact_endpoint_for_display

    request, sensitive_params, sensitive_body_fields, sensitive_headers = event_request
    return redact_endpoint_for_display(
        str(request.url_path),
        sensitive_params,
        sensitive_body_fields,
        sensitive_headers,
    )


def _context_header_is_semantic_excluded(context: str) -> bool:
    excluded = _scan_request_scope.get()[0]
    if not excluded:
        return False
    kind, _, rest = context.partition(":")
    if kind != "header":
        return False
    name = rest.removesuffix(":embedded_json")
    return name.strip().lower() in excluded


def _scan_value_budget_exhausted(
    client_ip: str, patterns: "_HasScanConfig | None" = None
) -> bool:
    count = _scanned_value_count.get() + 1
    _scanned_value_count.set(count)
    cap = _scan_value_cap.get()
    if count <= cap:
        return False
    if count == cap + 1:
        logger.warning(
            "detection_max_scan_values (%d) reached for client %s; remaining "
            "request values are scanned once more as one block",
            cap,
            log_ip(client_ip, _config_of(patterns)),
        )
    return True


def _scan_char_budget_exhausted(
    client_ip: str, value_length: int, patterns: "_HasScanConfig | None" = None
) -> bool:
    consumed_before = _scanned_char_count.get()
    cap = _scan_char_cap.get()
    if consumed_before >= cap:
        if not _scan_char_cap_warned.get():
            _scan_char_cap_warned.set(True)
            logger.warning(
                "detection_max_scan_chars (%d) reached for client %s; remaining "
                "request values are scanned once more as one block",
                cap,
                log_ip(client_ip, _config_of(patterns)),
            )
        return True
    _scanned_char_count.set(consumed_before + value_length)
    return False


def _scan_budget_exhausted(
    client_ip: str, value: str, patterns: "_HasScanConfig | None" = None
) -> bool:
    if _scan_value_budget_exhausted(client_ip, patterns):
        return True
    return _scan_char_budget_exhausted(client_ip, len(value), patterns)


def _scan_budget_spent() -> bool:
    return (
        _scanned_value_count.get() >= _scan_value_cap.get()
        or _scanned_char_count.get() >= _scan_char_cap.get()
    )


@contextmanager
def _fresh_value_budget() -> Iterator[None]:
    count_token = _scanned_value_count.set(0)
    char_token = _scanned_char_count.set(0)
    try:
        yield
    finally:
        _scanned_value_count.reset(count_token)
        _scanned_char_count.reset(char_token)


class _BudgetThatIsNeverSpent:
    """Scans a value outside the budget once the budget is spent."""

    __slots__ = ("_tokens",)

    def __init__(self) -> None:
        self._tokens: tuple[contextvars.Token[int], contextvars.Token[int]] | None = (
            None
        )

    def __enter__(self) -> None:
        if _scan_budget_spent():
            self._tokens = (_scanned_value_count.set(0), _scanned_char_count.set(0))

    def __exit__(self, *_exc: object) -> None:
        if self._tokens is not None:
            _scanned_value_count.reset(self._tokens[0])
            _scanned_char_count.reset(self._tokens[1])


def _budget_that_is_never_spent() -> _BudgetThatIsNeverSpent:
    return _BudgetThatIsNeverSpent()


def _skip_counter() -> _ScanSkips:
    return _scan_skips.get() or _ScanSkips()


@contextmanager
def _embedded_json_scan() -> Iterator[None]:
    token = _inside_embedded_json.set(True)
    try:
        yield
    finally:
        _inside_embedded_json.reset(token)


@contextmanager
def _skipping_whole_value_path_rows() -> Iterator[None]:
    token = _whole_value_path_rows_skipped.set(True)
    try:
        yield
    finally:
        _whole_value_path_rows_skipped.reset(token)


def _note_skipped_value(context: str, enabled_categories: set[str] | None) -> None:
    skips = _scan_skips.get()
    if skips is None or _inside_embedded_json.get():
        return
    skips.count += 1
    skips.categories = (
        None if enabled_categories is None else frozenset(enabled_categories)
    )
    skips.semantic_excluded = _context_header_is_semantic_excluded(context)


def _json_depth_cap_value() -> int:
    return _json_depth_cap.get()


def _warn_json_depth_cap_reached_once(
    client_ip: str, patterns: "_HasScanConfig | None" = None
) -> None:
    if _json_depth_warned.get():
        return
    _json_depth_warned.set(True)
    logger.warning(
        "detection_max_json_depth (%d) reached for client %s; nested content "
        "below that depth is scanned as text",
        _json_depth_cap.get(),
        log_ip(client_ip, _config_of(patterns)),
    )


# the over_length cap: a longer header is blocked while a pattern needs a scan
_MAX_USER_AGENT_MATCH_LENGTH = MAX_HEADER_OCTETS


def _user_agent_verdict(
    user_agent: str, patterns: list[str]
) -> UserAgentVerdict | None:
    if not patterns:
        return None
    return user_agent_verdict(plan_set_of(patterns), user_agent)


async def _user_agent_matches_blocked_pattern(
    user_agent: str, patterns: list[str]
) -> bool:
    if not patterns:
        return False
    return user_agent_verdict(plan_set_of(patterns), user_agent) is not None


async def _first_blocked_user_agent_pattern(
    user_agent: str, patterns: list[str]
) -> str | None:
    verdict = _user_agent_verdict(user_agent, patterns)
    return None if verdict is None else verdict.pattern


async def _fallback_pattern_check(
    value: str,
    client_ip: str,
    context: str,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str]:
    from guard_core.detection_engine.binary_prefix import build_binary_prefix
    from guard_core.handlers.suspatterns_handler import active_sus_patterns

    sus_patterns_handler = patterns if patterns is not None else active_sus_patterns()
    normalized_context = sus_patterns_handler._normalize_context(context)
    all_compiled = await sus_patterns_handler.get_all_compiled_patterns()
    binary_prefix = build_binary_prefix(value)
    mark_token = _open_cpu_pass()
    try:
        for pattern, _contexts, category in all_compiled:
            _charge_inline_cpu()
            if _scan_time_budget_exhausted():
                return True, "Scan time budget exhausted (fallback)"
            pattern_start = time.monotonic()
            try:
                threat, _ = await sus_patterns_handler._check_regex_pattern(
                    pattern,
                    value,
                    client_ip,
                    pattern_start,
                    category,
                    context=normalized_context,
                    binary_prefix=binary_prefix,
                )
            except ScanBudgetSpent:
                return True, "Scan time budget exhausted (fallback)"
            except RecursionError:
                logger.warning(
                    "Fallback pattern search hit the regex engine's recursion "
                    "limit on pattern %r; skipping it and continuing the "
                    "fallback scan",
                    _redact_pattern_source(pattern.pattern),
                )
                continue
            if threat:
                return True, "Value matched pattern (fallback)"
        return False, ""
    finally:
        _close_cpu_pass(mark_token)


class LazyPreview:
    """A log and event preview that is only built when a threat is reported.

    Building the redacted display of a value (a URL, a JSON blob, a header) cost
    27 to 31% of the scan CPU on traffic that is almost never a threat, so the
    callers hand over the recipe and the first reader that needs the text, the
    log line or the threat event, builds it once. The presence of a preview, not
    its text, still decides whether embedded JSON is redacted in full, which is
    why a caller with no preview passes ``json_redact_all`` itself.
    """

    __slots__ = ("_build", "_resolved", "_value")

    def __init__(self, build: Callable[[], str | None]) -> None:
        self._build = build
        self._resolved = False
        self._value: str | None = None

    def resolve(self) -> str | None:
        if not self._resolved:
            self._value = self._build()
            self._resolved = True
        return self._value


def _resolve_preview(preview: "str | LazyPreview | None") -> str | None:
    """Return the preview text, building a lazy one on first use."""
    return preview.resolve() if isinstance(preview, LazyPreview) else preview


def _resolve_json_redact_all(
    content_preview: "str | LazyPreview | None", json_redact_all: bool | None
) -> bool:
    """Decide embedded-JSON redaction from the caller's flag, else from the preview.

    The preview is only tested for presence here, never resolved, so a lazy
    preview stays unbuilt on every request that is not a threat.
    """
    if json_redact_all is not None:
        return json_redact_all
    return content_preview is not None


_JSON_CONTAINER_START = re.compile(r"[ \t\n\r]*[\[{]").match


async def _check_embedded_json_if_applicable(
    value: str,
    context: str,
    client_ip: str,
    correlation_id: str,
    enabled_categories: set[str] | None,
    scan_embedded_json: bool,
    content_preview: "str | LazyPreview | None",
    sensitive_body_fields: frozenset[str],
    excluded_body_fields: frozenset[str],
    json_redact_all: bool | None,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict], str | None] | None:
    if not scan_embedded_json or _JSON_CONTAINER_START(value) is None:
        return None

    from guard_core._utils.embedded_json_scan import _check_embedded_json

    json_result = await _check_embedded_json(
        value,
        context,
        client_ip,
        correlation_id,
        enabled_categories,
        excluded_body_fields,
        sensitive_body_fields,
        redact_all=_resolve_json_redact_all(content_preview, json_redact_all),
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if json_result is None or not json_result[0]:
        return None
    return json_result


async def _check_value_enhanced(
    value: str,
    context: str,
    client_ip: str,
    correlation_id: str,
    enabled_categories: set[str] | None = None,
    scan_embedded_json: bool = True,
    content_preview: "str | LazyPreview | None" = None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    json_redact_all: bool | None = None,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict], str | None]:
    from guard_core.handlers.suspatterns_handler import active_sus_patterns

    if _scan_budget_exhausted(client_ip, value, patterns):
        _note_skipped_value(context, enabled_categories)
        return False, "", [], None

    json_hit = await _check_embedded_json_if_applicable(
        value,
        context,
        client_ip,
        correlation_id,
        enabled_categories,
        scan_embedded_json,
        content_preview,
        sensitive_body_fields,
        excluded_body_fields,
        json_redact_all,
        sensitive_params,
        patterns=patterns,
    )
    if json_hit is not None:
        return json_hit

    try:
        result = await (
            patterns if patterns is not None else active_sus_patterns()
        ).detect(
            content=value,
            ip_address=client_ip,
            context=context,
            correlation_id=correlation_id,
            enabled_categories=enabled_categories,
            content_preview=content_preview,
        )

        if not result["is_threat"]:
            return False, "", [], None

        threats: list[dict] = list(result.get("threats", []))
        if threats:
            return True, _build_threats_message(threats), threats, None

        return True, "Threat detected", threats, None

    except PatternScanError:
        raise
    except (RecursionError, BodyReadFailedError) as error:
        note_scan_surface(error, context)
        raise
    except Exception as e:
        logger.error(
            f"Enhanced detection failed: "
            f"{redacted_exception_text(e)}, falling back to basic check"
        )
        detected, trigger = await _fallback_pattern_check(
            value, client_ip, context, patterns=patterns
        )
        return detected, trigger, [], None


_LOG_VALUE_MASK_WINDOW = 4096


def _shown_match(value: str) -> str:
    shown = mask_name_shapes(value[:_LOG_VALUE_MASK_WINDOW])[:100]
    return f"{shown}..." if len(value) > 100 else shown


def _log_detected_component(
    value: str,
    component_name: str,
    client_ip: str,
    log_level: str | None,
    category: str | None = None,
    patterns: "_HasScanConfig | None" = None,
) -> None:
    if log_level is None:
        return
    message = "Potential attack detected from"
    config = _config_of(patterns)
    details = (
        f"{log_ip(client_ip, config)}: "
        f"{log_match(lambda: _shown_match(value), category, config)}"
    )
    reason_message = f"Suspicious pattern in {mask_name_shapes(component_name)}"
    _log_at_level(logger, log_level, f"{message} {details} - {reason_message}")


def _categories_of(threats: list[dict]) -> str | None:
    named = {str(threat["category"]) for threat in threats if threat.get("category")}
    return ",".join(sorted(named)) or None


async def _check_request_component(
    value: str,
    context: str,
    component_name: str,
    client_ip: str,
    correlation_id: str,
    enabled_categories: set[str] | None,
    log_level: str | None,
    scan_embedded_json: bool = True,
    content_preview: "str | LazyPreview | None" = None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    json_redact_all: bool | None = None,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    detected, trigger, threats, log_override = await _check_value_enhanced(
        value,
        context,
        client_ip,
        correlation_id,
        enabled_categories,
        scan_embedded_json,
        content_preview=content_preview,
        sensitive_body_fields=sensitive_body_fields,
        excluded_body_fields=excluded_body_fields,
        json_redact_all=json_redact_all,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if detected:
        resolved = _resolve_preview(content_preview)
        fallback = resolved if resolved is not None else value
        _log_detected_component(
            log_override if log_override is not None else fallback,
            component_name,
            client_ip,
            log_level,
            category=_categories_of(threats),
            patterns=patterns,
        )
    return detected, trigger, threats


async def _scan_component_name(
    name: str,
    context: str,
    label: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    content_preview: "str | LazyPreview | None" = None,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    return await _check_request_component(
        name,
        context,
        label,
        client_ip,
        correlation_id,
        enabled_categories,
        log_level,
        scan_embedded_json=False,
        content_preview=content_preview,
        patterns=patterns,
    )


def _check_always_scan_header(value: str) -> tuple[bool, str, list[dict]]:
    from guard_core.handlers.suspatterns_handler import ALWAYS_SCAN_HEADER_PATTERNS

    for pattern in ALWAYS_SCAN_HEADER_PATTERNS:
        match = pattern.search(value)
        if match:
            threat = {
                "type": "regex",
                "pattern": pattern.pattern,
                "match": _sanitize_for_reporting(match.group()),
                "position": match.start(),
                "category": "cmd_injection",
            }
            trigger = (
                f"Value matched pattern '{_redact_pattern_source(pattern.pattern)}'"
            )
            return True, trigger, [threat]
    return False, "", []
