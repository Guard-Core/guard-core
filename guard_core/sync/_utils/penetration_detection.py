import functools
from collections.abc import Callable, Mapping
from typing import TYPE_CHECKING

from guard_core.exceptions import BodyReadFailedError, BodyReadStalledError
from guard_core.sync._utils.app_scope import release_config_to_app
from guard_core.sync._utils.body_content_scan import (
    _scan_headers,
    _scan_query_param_value,
    _scan_query_params,
    _scan_request_body_in_budget,
)
from guard_core.sync._utils.body_reader import (
    _read_capped_body_or_raise,
    inspect_limit_fix_hint,
    read_body_for_inspection,
    resolve_inspect_cap,
)
from guard_core.sync._utils.detection_config import (
    _resolve_binary_min_run_length,
    _resolve_body_field_category_skips,
    _resolve_declared_path_params,
    _resolve_enabled_categories,
    _resolve_excluded_body_fields,
    _resolve_excluded_headers,
    _resolve_excluded_params,
    _resolve_log_level,
    _resolve_max_json_depth,
    _resolve_max_scan_chars,
    _resolve_max_scan_seconds,
    _resolve_max_scan_values,
    _resolve_operator_excluded_headers,
    _resolve_scan_body,
    _resolve_semantic_excluded_headers,
    _resolve_sensitive_log_body_fields,
    _resolve_sensitive_log_headers,
    _resolve_sensitive_log_params,
)
from guard_core.sync._utils.detection_result_builders import (
    _build_body_read_error,
    _build_detection_hit,
    _build_detection_miss,
    _build_read_error_of,
)
from guard_core.sync._utils.detection_scan import (
    LazyPreview,
    _budget_that_is_never_spent,
    _check_request_component,
    _scan_value_budget,
)
from guard_core.sync._utils.ip_extraction import (
    UNKNOWN_CLIENT_IDENTITY,
    _canonicalize_ip,
    extract_client_ip,
)
from guard_core.sync._utils.request_logging import redact_url_for_display
from guard_core.sync._utils.request_path import resolve_dot_and_empty_segments
from guard_core.sync._utils.route_gate import (
    declared_path_param_values,
    declared_path_params_var,
    route_knowledge,
    route_state_template,
    scanning_declared_path_param_values,
    static_file_state_served,
)
from guard_core.sync._utils.scan_config_scope import (
    ScanConfigScope,
    configure_lock,
    scan_config_scope_of,
)
from guard_core.sync.detection_engine.base64_decode import scan_saw_decompression_cut
from guard_core.sync.detection_engine.compressed_payloads import (
    bounded_inflate,
    is_likely_decompression_bomb,
)
from guard_core.sync.detection_result import DetectionResult
from guard_core.sync.handlers._suspatterns_sources import (
    _DEFAULT_MAX_BODY_INSPECT_BYTES,
    _scan_window_bytes,
)
from guard_core.sync.handlers.suspatterns_handler import (
    SusPatternsManager,
    sus_patterns_handler,
    sus_patterns_manager_for,
)
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

if TYPE_CHECKING:
    from guard_core.models import SyncSecurityConfig
    from guard_core.sync.decorators.base import RouteConfig


def _scan_url_path_variants(
    request: SyncGuardRequest,
    redacted_url_path: LazyPreview,
    client_ip: str,
    correlation_id: str,
    enabled_categories: set[str] | None,
    log_level: str | None,
    sensitive_body_fields: frozenset[str],
    excluded_body_fields: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    literal_path = request.url_path
    resolved_path = resolve_dot_and_empty_segments(literal_path)
    variants = (
        (literal_path,)
        if resolved_path == literal_path
        else (literal_path, resolved_path)
    )
    detected, trigger, threats = False, "", list[dict]()
    for variant in variants:
        with _budget_that_is_never_spent():
            detected, trigger, threats = _check_request_component(
                variant,
                "url_path",
                "URL path",
                client_ip,
                correlation_id,
                enabled_categories,
                log_level,
                content_preview=redacted_url_path,
                sensitive_body_fields=sensitive_body_fields,
                excluded_body_fields=excluded_body_fields,
                json_redact_all=False,
                patterns=patterns,
            )
        if detected:
            break
    return detected, trigger, threats


def _scan_declared_path_param_values(
    request: SyncGuardRequest,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str],
    excluded_body_fields: frozenset[str],
    sensitive_headers: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    for name, value in declared_path_param_values(request.url_path):
        with scanning_declared_path_param_values():
            detected, trigger, threats = _scan_query_param_value(
                name,
                name,
                value,
                enabled_categories,
                client_ip,
                correlation_id,
                log_level,
                sensitive_params,
                sensitive_body_fields,
                excluded_body_fields,
                sensitive_headers,
                patterns=patterns,
            )
        if detected:
            return True, f"Path param '{name}': {trigger}", threats
    return False, "", []


def _scan_request_surface(
    request: SyncGuardRequest,
    excluded_params: Mapping[str, frozenset[str]],
    excluded_headers: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_headers: frozenset[str],
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    operator_excluded_headers: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> DetectionResult | None:
    detected, trigger, threats = _scan_query_params(
        request,
        excluded_params,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_params,
        sensitive_body_fields,
        excluded_body_fields,
        sensitive_headers,
        patterns=patterns,
    )
    if detected:
        return _build_detection_hit(trigger, threats)

    redacted_url_path = LazyPreview(
        lambda: redact_url_for_display(
            request.url_path,
            sensitive_params,
            sensitive_body_fields,
            sensitive_headers,
        )
    )
    detected, trigger, threats = _scan_url_path_variants(
        request,
        redacted_url_path,
        client_ip,
        correlation_id,
        enabled_categories,
        log_level,
        sensitive_body_fields,
        excluded_body_fields,
        patterns=patterns,
    )
    if detected:
        return _build_detection_hit(f"URL path: {trigger}", threats)

    if declared_path_params_var.get():
        detected, trigger, threats = _scan_declared_path_param_values(
            request,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_params,
            sensitive_body_fields,
            excluded_body_fields,
            sensitive_headers,
            patterns=patterns,
        )
        if detected:
            return _build_detection_hit(trigger, threats)

    detected, trigger, threats = _scan_headers(
        request,
        excluded_headers,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_headers,
        sensitive_body_fields,
        excluded_body_fields,
        sensitive_params,
        operator_excluded_headers,
        patterns=patterns,
    )
    if detected:
        return _build_detection_hit(trigger, threats)

    return None


_BODY_PAST_CAP_DETAIL = (
    "the body is past the inspect cap, so only its first bytes were scanned"
)


_BODY_DECOMPRESSED_PAST_CAP_DETAIL = (
    "the unpacked content of a compressed body or value is past the inspect cap "
    "(its wire size can be under it), so only its first unpacked bytes were scanned"
)


def _unpacked_past_cap_detail(content_type: str, likely_bomb: bool) -> str:
    bomb = ", a likely decompression bomb" if likely_bomb else ""
    hint = inspect_limit_fix_hint(content_type)
    return f"{_BODY_DECOMPRESSED_PAST_CAP_DETAIL}{bomb} ({hint})"


def _with_value_cut_outcome(
    result: DetectionResult,
    config: "SyncSecurityConfig | None",
    content_type: str,
) -> DetectionResult:
    if (
        config is None
        or result.is_threat
        or result.body_read_error is not None
        or not scan_saw_decompression_cut.get()
    ):
        return result
    return _build_body_read_error(False, _unpacked_past_cap_detail(content_type, False))


# A multipart body goes to the scan as bytes: its scan decodes while it parses, so
# the decoded body never sits next to the parsed parts. Every other body is
# decoded here. The two forms are C callables, so the choice adds no Python call
# to a request.
_BODY_FOR_SCAN: dict[bool, Callable[[bytes], str | bytes]] = {
    False: functools.partial(bytes.decode, encoding="utf-8", errors="surrogateescape"),
    True: bytes,
}


def _inflate_gzip_body(
    body_bytes: bytes, inspect_cap: int | None
) -> tuple[bytes, bool]:
    # a gzip stream starts 0x1f 0x8b, a zlib stream 0x78 (bounded_inflate checks the
    # rest); every other body is returned without a call
    first = body_bytes[:1]
    if first != b"\x1f" and first != b"x":
        return body_bytes, False
    inflated = bounded_inflate(
        body_bytes, inspect_cap or _DEFAULT_MAX_BODY_INSPECT_BYTES
    )
    return (body_bytes, False) if inflated is None else inflated


def _read_body_for_scan(
    request: SyncGuardRequest,
    config: "SyncSecurityConfig | None",
    inspect_cap: int | None,
    client_ip: str,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bytes | None, bool]:
    if config is None or inspect_cap is None:
        return (
            _read_capped_body_or_raise(request, config, client_ip, patterns=patterns),
            False,
        )
    return read_body_for_inspection(
        request, config, client_ip, inspect_cap, patterns=patterns
    )


def _scan_body_surface(
    request: SyncGuardRequest,
    config: "SyncSecurityConfig | None",
    route_config: "RouteConfig | None",
    inspect_cap: int | None,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str],
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> DetectionResult:
    if not _resolve_scan_body(config, route_config):
        return _build_detection_miss()

    try:
        body_bytes, past_cap = _read_body_for_scan(
            request, config, inspect_cap, client_ip, patterns=patterns
        )
    except BodyReadStalledError as error:
        return _build_body_read_error(True, error.detail)
    except BodyReadFailedError as error:
        return _build_read_error_of(error)
    if body_bytes is None:
        return _build_detection_miss()

    wire_size = len(body_bytes)
    body_bytes, decompression_cut = _inflate_gzip_body(body_bytes, inspect_cap)

    content_type = request.headers.get("content-type") or ""
    scanned_body = _BODY_FOR_SCAN["multipart/form-data" in content_type.lower()](
        body_bytes
    )
    detected, trigger, threats = _scan_request_body_in_budget(
        scanned_body,
        content_type,
        excluded_body_fields,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        sensitive_params,
        patterns=patterns,
    )
    if detected:
        return _build_detection_hit(trigger, threats)
    if decompression_cut and inspect_cap is not None:
        return _build_body_read_error(
            False,
            _unpacked_past_cap_detail(
                content_type,
                is_likely_decompression_bomb(wire_size, len(body_bytes)),
            ),
        )
    if past_cap:
        hint = inspect_limit_fix_hint(content_type)
        return _build_body_read_error(False, f"{_BODY_PAST_CAP_DETAIL} ({hint})")
    return _build_detection_miss()


def _ensure_detection_singleton_configured(
    config: "SyncSecurityConfig | None",
) -> SusPatternsManager:
    if config is None:
        return sus_patterns_handler
    manager = config._guard_pattern_manager
    # Not manager._config: that may be held weakly, and reading it is a call on
    # every warm request.
    if manager is not None:
        configured_for = manager._configured_for
        # A state reset to the legacy one (no compiler) is not configured.
        if (
            configured_for is not None
            and configured_for() is config
            and manager._detection_state.compiler is not None
        ):
            return manager
    bound = sus_patterns_manager_for(config, bind=True)
    if bound._detection_state.compiler is None or bound._config is not config:
        bound.configure(config)
        release_config_to_app(bound, config, "_config")
    return bound


def _configured_manager_and_scope(
    config: "SyncSecurityConfig | None",
) -> "tuple[SusPatternsManager, ScanConfigScope | None]":
    with configure_lock:
        manager = _ensure_detection_singleton_configured(config)
        return manager, scan_config_scope_of(config, manager)


def detect_penetration_attempt(
    request: SyncGuardRequest,
    config: "SyncSecurityConfig | None" = None,
    route_config: "RouteConfig | None" = None,
) -> DetectionResult:
    import uuid

    patterns_manager, config_scope = _configured_manager_and_scope(config)

    if config is not None:
        client_ip = extract_client_ip(request, config)
    else:
        client_ip = (
            _canonicalize_ip(
                request.client_host, config=patterns_manager._scan_config()
            )
            if request.client_host
            else UNKNOWN_CLIENT_IDENTITY
        )
    correlation_id = str(uuid.uuid4())

    excluded_params = _resolve_excluded_params(config, route_config)
    excluded_body_fields = _resolve_excluded_body_fields(config, route_config)
    body_field_category_skips = _resolve_body_field_category_skips(config, route_config)
    enabled_categories = _resolve_enabled_categories(config, route_config)
    excluded_headers = _resolve_excluded_headers(config, route_config)
    operator_excluded_headers = _resolve_operator_excluded_headers(config, route_config)
    log_level = _resolve_log_level(config)
    sensitive_headers = _resolve_sensitive_log_headers(config)
    sensitive_params = _resolve_sensitive_log_params(config)
    sensitive_body_fields = _resolve_sensitive_log_body_fields(config)
    max_scan_values = _resolve_max_scan_values(config)
    max_json_depth = _resolve_max_json_depth(config)
    max_scan_chars = _resolve_max_scan_chars(config)
    binary_min_run = _resolve_binary_min_run_length(config)
    max_scan_seconds = _resolve_max_scan_seconds(config)
    semantic_excluded_headers = _resolve_semantic_excluded_headers(config, route_config)
    inspect_cap = (
        None
        if config is None
        else resolve_inspect_cap(
            config, route_config, request.headers.get("content-type")
        )
    )
    # The window is the request's inspect limit, never above the pattern validation cap
    # (the larger of the two limits), which a route raised past both limits keeps.
    scan_window = (
        None if inspect_cap is None else min(inspect_cap, _scan_window_bytes(config))
    )

    scan_saw_decompression_cut.set(False)
    with (
        route_knowledge(
            route_state_template(request.state),
            static_file_state_served(request.state),
            _resolve_declared_path_params(route_config),
        ),
        _scan_value_budget(
            max_scan_values,
            max_json_depth,
            max_scan_chars,
            binary_min_run,
            max_scan_seconds,
            semantic_excluded_headers,
            (request, sensitive_params, sensitive_body_fields, sensitive_headers),
            body_field_category_skips,
            patterns_manager,
            config_scope,
            scan_window,
        ),
    ):
        try:
            surface_hit = _scan_request_surface(
                request,
                excluded_params,
                excluded_headers,
                enabled_categories,
                client_ip,
                correlation_id,
                log_level,
                sensitive_headers,
                sensitive_params,
                sensitive_body_fields,
                frozenset(excluded_body_fields),
                operator_excluded_headers,
                patterns=patterns_manager,
            )
            if surface_hit is not None:
                surface_hit.correlation_id = correlation_id
                return surface_hit

            body_result = _scan_body_surface(
                request,
                config,
                route_config,
                inspect_cap,
                excluded_body_fields,
                enabled_categories,
                client_ip,
                correlation_id,
                log_level,
                sensitive_body_fields,
                sensitive_params,
                patterns=patterns_manager,
            )
            body_result = _with_value_cut_outcome(
                body_result, config, request.headers.get("content-type") or ""
            )
            body_result.correlation_id = correlation_id
            return body_result
        except BodyReadFailedError as error:
            read_error = _build_read_error_of(error)
            read_error.correlation_id = correlation_id
            return read_error
