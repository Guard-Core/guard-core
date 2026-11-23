"""The header scan as it was before cookie chunk detection: every Cookie pair on its own
and no rejoined values. The cost pin counts it against the current scan on the same
request, so the bar (nothing slower than the per-pair scan) is an in-test comparison.
The body is guard_core/_utils/body_content_scan.py at 4ac7275d, lines 310 to 588.
"""

from collections.abc import Iterator
from typing import TYPE_CHECKING

from guard_core.protocols.request_protocol import GuardRequestHeaders
from guard_core.sync._utils.body_content_scan import _lazy_display
from guard_core.sync._utils.detection_config import (
    _excluded_header_effective_categories,
    _host_header_names_an_internal_host,
)
from guard_core.sync._utils.detection_scan import (
    LazyPreview,
    _check_always_scan_header,
    _check_request_component,
    _log_detected_component,
    _scan_component_name,
    _skip_counter,
)
from guard_core.sync._utils.request_logging import redact_blob_preview_for_display
from guard_core.sync._utils.scan_remainder import (
    _scan_surface_remainder,
    _SurfaceRemainder,
)
from guard_core.sync._utils.sensitive_names import name_is_sensitive
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

if TYPE_CHECKING:
    from guard_core.sync.handlers.suspatterns_handler import SusPatternsManager


def _scan_excluded_header_component(
    key: str,
    value: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_params: frozenset[str] = frozenset(),
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    sensitive_headers: frozenset[str] = frozenset(),
    internal_host: bool = False,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if enabled_categories is None or "cmd_injection" in enabled_categories:
        detected, trigger, threats = _check_always_scan_header(key)
        if detected:
            _log_detected_component(key, f"header name '{key}'", client_ip, log_level)
            return True, f"Header name '{key}': {trigger}", threats
        detected, trigger, threats = _check_always_scan_header(value)
        if detected:
            display = redact_blob_preview_for_display(
                value, sensitive_params, sensitive_body_fields, sensitive_headers
            )
            _log_detected_component(display, f"header '{key}'", client_ip, log_level)
            return True, f"Header '{key}': {trigger}", threats

    effective_categories = _excluded_header_effective_categories(
        key, value, enabled_categories, internal_host
    )
    if effective_categories is not None and not effective_categories:
        return None
    return _scan_normal_header_component(
        key,
        value,
        effective_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields=sensitive_body_fields,
        excluded_body_fields=excluded_body_fields,
        sensitive_params=sensitive_params,
        sensitive_headers=sensitive_headers,
        patterns=patterns,
    )


def _scan_normal_header_component(
    key: str,
    value: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    content_preview: str | LazyPreview | None = None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    sensitive_headers: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    detected, trigger, threats = _scan_component_name(
        key,
        f"header:{key}",
        f"header name '{key}'",
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        patterns=patterns,
    )
    if detected:
        return True, f"Header name '{key}': {trigger}", threats
    json_redact_all = None
    if content_preview is None:
        content_preview = _lazy_display(
            value, sensitive_params, sensitive_body_fields, sensitive_headers
        )
        json_redact_all = False
    detected, trigger, threats = _check_request_component(
        value,
        f"header:{key}",
        f"header '{key}'",
        client_ip,
        correlation_id,
        enabled_categories,
        log_level,
        content_preview=content_preview,
        sensitive_body_fields=sensitive_body_fields,
        excluded_body_fields=excluded_body_fields,
        json_redact_all=json_redact_all,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if detected:
        return True, f"Header '{key}': {trigger}", threats
    return None


def _scan_sensitive_header(
    key: str,
    value: str,
    excluded_headers: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if key.strip().lower() in excluded_headers:
        hit = _scan_excluded_header_component(
            key,
            value,
            enabled_categories,
            client_ip,
            correlation_id,
            None,
            sensitive_body_fields=sensitive_body_fields,
            excluded_body_fields=excluded_body_fields,
            patterns=patterns,
        )
    else:
        hit = _scan_normal_header_component(
            key,
            value,
            enabled_categories,
            client_ip,
            correlation_id,
            None,
            content_preview="[REDACTED]",
            sensitive_body_fields=sensitive_body_fields,
            excluded_body_fields=excluded_body_fields,
            patterns=patterns,
        )
    if hit is not None:
        _log_detected_component("[REDACTED]", f"header '{key}'", client_ip, log_level)
    return hit


def _header_items_to_scan(headers: GuardRequestHeaders) -> Iterator[tuple[str, str]]:
    for key, value in headers.items():
        if key.strip().lower() != "cookie":
            yield key, value
            continue
        for pair in value.split(";"):
            if stripped := pair.strip(" "):
                yield key, stripped


def _scan_header_item(
    key: str,
    value: str,
    internal_host: bool,
    excluded_headers: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_headers: frozenset[str],
    sensitive_body_fields: frozenset[str],
    excluded_body_fields: frozenset[str],
    sensitive_params: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if name_is_sensitive(key, sensitive_headers):
        return _scan_sensitive_header(
            key,
            value,
            excluded_headers,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            excluded_body_fields,
            patterns=patterns,
        )
    if key.strip().lower() in excluded_headers:
        return _scan_excluded_header_component(
            key,
            value,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_params,
            sensitive_body_fields,
            excluded_body_fields,
            sensitive_headers,
            internal_host,
            patterns=patterns,
        )
    return _scan_normal_header_component(
        key,
        value,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields=sensitive_body_fields,
        excluded_body_fields=excluded_body_fields,
        sensitive_params=sensitive_params,
        sensitive_headers=sensitive_headers,
        patterns=patterns,
    )


def _scan_headers(
    request: SyncGuardRequest,
    excluded_headers: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_headers: frozenset[str] = frozenset(),
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    operator_excluded_headers: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    items = list(_header_items_to_scan(request.headers))
    internal_host = any(
        key.strip().lower() == "host" and _host_header_names_an_internal_host(value)
        for key, value in items
    )
    remainder = _SurfaceRemainder()
    skips = _skip_counter()
    for key, value in items:
        if key.strip().lower() in operator_excluded_headers:
            continue
        skipped_before = skips.count
        hit = _scan_header_item(
            key,
            value,
            internal_host,
            excluded_headers,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_headers,
            sensitive_body_fields,
            excluded_body_fields,
            sensitive_params,
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped_before:
            remainder.add(
                f"{key}: {value}\r\n",
                name_is_sensitive(key, sensitive_headers),
                (key, value),
            )
    if not remainder:
        return False, "", []
    return _scan_surface_remainder(
        remainder,
        "",
        "header",
        "Remaining headers",
        client_ip,
        correlation_id,
        log_level,
        lambda piece: redact_blob_preview_for_display(
            piece, sensitive_params, sensitive_body_fields, sensitive_headers
        ),
        patterns=patterns,
    )
