import re
from collections import Counter, deque
from collections.abc import Collection, Iterator, Mapping, MutableSequence
from contextlib import contextmanager
from operator import itemgetter
from typing import TYPE_CHECKING
from urllib.parse import parse_qsl

from guard_core._utils.body_form_scan import (
    _multipart_part_entries,
    _multipart_text_parts,
    _scan_form_body,
    _scan_multipart_body,
    _scan_multipart_body_in_budget,
    _scan_multipart_part,
)
from guard_core._utils.body_json_scan import (
    _MONGO_OPERATOR_KEY_RE,
    _mongo_operator_key_hit,
    _redact_sensitive_json,
    _scan_capped_json_subtree,
    _scan_json_container_frame,
    _scan_json_content,
    _scan_json_dict_entry_key,
    _scan_json_entry_frame,
    _scan_json_value,
)
from guard_core._utils.detection_config import (
    _DEFAULT_MAX_SCAN_VALUES,
    _excluded_header_effective_categories,
    _host_header_names_an_internal_host,
    _param_scan_categories,
)
from guard_core._utils.detection_scan import (
    _JSON_CONTAINER_START,
    LazyPreview,
    _body_field_category_skips,
    _budget_that_is_never_spent,
    _categories_of,
    _check_always_scan_header,
    _check_request_component,
    _log_detected_component,
    _resolve_preview,
    _scan_budget_exhausted,
    _scan_component_name,
    _scan_request_scope,
    _scan_value_budget,
    _semantic_excluded_headers,
    _skip_counter,
    _skipping_whole_value_path_rows,
)
from guard_core._utils.embedded_json_scan import (
    _scan_escaped_literals_through_exclusions,
    _scan_string_literals,
)
from guard_core._utils.request_logging import (
    PREVIEW_REDACTION_WINDOW_CHARS,
    redact_blob_for_display,
    redact_blob_preview_for_display,
)
from guard_core._utils.scan_remainder import (
    _scan_surface_remainder,
    _SurfaceRemainder,
    _wire_pair,
)
from guard_core._utils.sensitive_names import (
    has_sensitive_name_token,
    mask_name_shapes,
    name_is_sensitive,
)
from guard_core.protocols.request_protocol import GuardRequest, GuardRequestHeaders

if TYPE_CHECKING:
    from guard_core.handlers.suspatterns_handler import SusPatternsManager

__all__ = [
    "_MONGO_OPERATOR_KEY_RE",
    "_mongo_operator_key_hit",
    "_multipart_part_entries",
    "_multipart_text_parts",
    "_redact_sensitive_json",
    "_scan_blob_body",
    "_scan_body_field",
    "_scan_capped_json_subtree",
    "_scan_excluded_header_component",
    "_scan_form_body",
    "_scan_headers",
    "_scan_json_container_frame",
    "_scan_json_content",
    "_scan_json_dict_entry_key",
    "_scan_json_entry_frame",
    "_scan_json_value",
    "_scan_multipart_body",
    "_scan_multipart_body_in_budget",
    "_scan_multipart_part",
    "_scan_normal_header_component",
    "_scan_query_param_value",
    "_scan_query_params",
    "_scan_request_body",
    "_scan_request_body_in_budget",
    "_scan_sensitive_header",
]


def _non_sensitive_display(
    value: str,
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str],
    sensitive_headers: frozenset[str] = frozenset(),
) -> tuple[str | None, bool | None]:
    shown = value[:PREVIEW_REDACTION_WINDOW_CHARS]
    redacted = redact_blob_preview_for_display(
        value, sensitive_params, sensitive_body_fields, sensitive_headers
    )
    if redacted == shown:
        return None, None
    return redacted, False


def _lazy_display(
    value: str,
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str],
    sensitive_headers: frozenset[str] = frozenset(),
) -> LazyPreview:
    return LazyPreview(
        lambda: _non_sensitive_display(
            value, sensitive_params, sensitive_body_fields, sensitive_headers
        )[0]
    )


def _query_name_is_sensitive(
    key: str, sensitive_params: frozenset[str], sensitive_headers: frozenset[str]
) -> bool:
    normalized_key = key.strip().lower()
    return (
        normalized_key in sensitive_params
        or normalized_key in sensitive_headers
        or has_sensitive_name_token(key.strip())
    )


async def _scan_query_param_value(
    key: str,
    key_preview: str,
    value: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    sensitive_headers: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    is_sensitive = _query_name_is_sensitive(key, sensitive_params, sensitive_headers)
    content_preview: str | LazyPreview = (
        "[REDACTED]"
        if is_sensitive
        else _lazy_display(
            value, sensitive_params, sensitive_body_fields, sensitive_headers
        )
    )
    json_redact_all = None if is_sensitive else False
    detected, trigger, threats = await _check_request_component(
        value,
        f"query_param:{key_preview}",
        f"query param '{key_preview}'",
        client_ip,
        correlation_id,
        enabled_categories,
        None if is_sensitive else log_level,
        content_preview=content_preview,
        sensitive_body_fields=sensitive_body_fields,
        excluded_body_fields=excluded_body_fields,
        json_redact_all=json_redact_all,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if detected and is_sensitive:
        _log_detected_component(
            "[REDACTED]",
            f"query param '{key_preview}'",
            client_ip,
            log_level,
            patterns=patterns,
        )
    return detected, trigger, threats


def _query_pairs_with_repeats(request: GuardRequest) -> list[tuple[str, str]]:
    pairs = list(request.query_params.items())
    full_url = getattr(request, "url_full", None)
    if not isinstance(full_url, str):
        return pairs
    query = full_url.partition("?")[2].partition("#")[0]
    if not query:
        return pairs
    unscanned = Counter(pairs)
    for pair in parse_qsl(query, keep_blank_values=True, separator="&"):
        if unscanned[pair] > 0:
            unscanned[pair] -= 1
        else:
            pairs.append(pair)
    return pairs


async def _scan_query_pair(
    key: str,
    value: str,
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
) -> tuple[bool, str, list[dict]] | None:
    key_preview = redact_blob_for_display(
        key, sensitive_params, sensitive_body_fields, sensitive_headers
    )
    detected, trigger, threats = await _scan_component_name(
        key,
        f"query_param:{key_preview}",
        f"query param name '{key_preview}'",
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        content_preview=key_preview,
        patterns=patterns,
    )
    if detected:
        return True, f"Query param name '{key_preview}': {trigger}", threats
    detected, trigger, threats = await _scan_query_param_value(
        key,
        key_preview,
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
        return True, f"Query param '{key_preview}': {trigger}", threats
    return None


async def _scan_query_params(
    request: GuardRequest,
    excluded_params: Collection[str] | Mapping[str, frozenset[str]],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_params: frozenset[str] = frozenset(),
    sensitive_body_fields: frozenset[str] = frozenset(),
    excluded_body_fields: frozenset[str] = frozenset(),
    sensitive_headers: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    all_enabled_categories = enabled_categories
    remainder = _SurfaceRemainder()
    skips = _skip_counter()
    for key, value in _query_pairs_with_repeats(request):
        scanned, enabled_categories = _param_scan_categories(
            key, excluded_params, all_enabled_categories
        )
        if not scanned:
            continue
        skipped_before = skips.count
        hit = await _scan_query_pair(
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
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped_before:
            remainder.add(
                _wire_pair(key, value),
                _query_name_is_sensitive(key, sensitive_params, sensitive_headers),
                (key, value),
            )
    if not remainder:
        return False, "", []
    return await _scan_surface_remainder(
        remainder,
        "&",
        "query_param",
        "Remaining query params",
        client_ip,
        correlation_id,
        log_level,
        lambda piece: redact_blob_preview_for_display(
            piece, sensitive_params, sensitive_body_fields, sensitive_headers
        ),
        patterns=patterns,
    )


async def _scan_excluded_header_component(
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
            _log_detected_component(
                key,
                f"header name '{key}'",
                client_ip,
                log_level,
                category=_categories_of(threats),
                patterns=patterns,
            )
            return True, f"Header name '{mask_name_shapes(key)}': {trigger}", threats
        detected, trigger, threats = _check_always_scan_header(value)
        if detected:
            display = redact_blob_preview_for_display(
                value, sensitive_params, sensitive_body_fields, sensitive_headers
            )
            _log_detected_component(
                display,
                f"header '{key}'",
                client_ip,
                log_level,
                category=_categories_of(threats),
                patterns=patterns,
            )
            return True, f"Header '{mask_name_shapes(key)}': {trigger}", threats

    effective_categories = _excluded_header_effective_categories(
        key, value, enabled_categories, internal_host
    )
    if effective_categories is not None and not effective_categories:
        return None
    return await _scan_normal_header_component(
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


async def _scan_normal_header_component(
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
    if value.__class__ is _CookieTail:
        # the name was scanned with the first pair; the cap still counts it as before
        _scan_budget_exhausted(client_ip, key, patterns)
    else:
        detected, trigger, threats = await _scan_component_name(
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
            return True, f"Header name '{mask_name_shapes(key)}': {trigger}", threats
    json_redact_all = None
    if content_preview is None:
        content_preview = _lazy_display(
            value, sensitive_params, sensitive_body_fields, sensitive_headers
        )
        json_redact_all = False
    detected, trigger, threats = await _check_request_component(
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
        return True, f"Header '{mask_name_shapes(key)}': {trigger}", threats
    return None


async def _scan_sensitive_header(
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
        hit = await _scan_excluded_header_component(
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
        hit = await _scan_normal_header_component(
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
        _log_detected_component(
            "[REDACTED]", f"header '{key}'", client_ip, log_level, patterns=patterns
        )
    return hit


class _CookieTail(str):
    """A Cookie value after the first one of its request: the header name was already
    scanned with the first, so this one skips the name scan."""

    __slots__ = ()


# The default record of the later Cookie pairs is a deque that holds nothing
# (maxlen 0): `+=` extends the caller's list in place and this one discards what it
# is given, so a call that passes no list keeps nothing and no per-request None test
# is paid.
_NO_RECORD: deque[str] = deque((), 0)


def _header_items_to_scan(
    headers: GuardRequestHeaders, later_cookie_pairs: MutableSequence[str] = _NO_RECORD
) -> Iterator[tuple[str, str]]:
    first_cookie_pair_seen = False
    for key, value in headers.items():
        if key.strip().lower() != "cookie":
            yield key, value
            continue
        for pair in value.split(";"):
            if not (stripped := pair.strip(" ")):
                continue
            if first_cookie_pair_seen:
                yield key, _CookieTail(stripped)
                later_cookie_pairs += (stripped,)
            else:
                yield key, stripped
                first_cookie_pair_seen = True


# a trailing index of at most 9 digits: int() of a longer run could hit the digit limit
_TRAILING_INDEX = re.compile(r"(.*?)(\d{1,9})").fullmatch


def _chunk_family_joins(pairs: list[str], values: list[str]) -> list[str]:
    # a chunk family: 2+ cookies, one stem, a trailing index (part1/part2, C1/C2, id.0);
    # joined in index order when that differs from header order or another cookie sits
    # between members (the header join is then not the family's text); one grouping pass
    families: dict[str, list[tuple[int, int, str]]] = {}
    for position, (pair, value) in enumerate(zip(pairs, values, strict=True)):
        if indexed := _TRAILING_INDEX(pair.partition("=")[0].strip()):
            families.setdefault(indexed[1], []).append(
                (int(indexed[2]), position, value)
            )
    joins = []
    for members in families.values():
        if len(members) < 2:
            continue
        in_index_order = "".join(
            value for _, _, value in sorted(members, key=itemgetter(0))
        )
        in_header_order = "".join(value for _, _, value in members)
        first, last = members[0][1], members[-1][1]
        if in_index_order != in_header_order or last - first >= len(members):
            joins.append(in_index_order)
    return joins


def _cookie_values_rejoined(items: list[tuple[str, str]]) -> list[str]:
    # An app that rejoins chunked cookies sees the values with no names and no
    # separator. A pair with no "=" is a value (Django's parser reads it so). Each
    # join is its own value to scan: the header order, then each out-of-order family.
    pairs = [value for key, value in items if key.strip().lower() == "cookie"]
    values = []
    for pair in pairs:
        name, sep, value = pair.partition("=")
        values.append(value if sep else name)
    return ["".join(values), *_chunk_family_joins(pairs, values)]


@contextmanager
def _signature_rows_only_for_cookie() -> Iterator[None]:
    # The semantic scorer over-fired on ordinary multi-cookie headers, so the
    # rejoined values meet the signature rows alone, in the walk and in the
    # remainder block (which names its excluded context from the second variable).
    excluded, event_request = _scan_request_scope.get()
    scope_token = _scan_request_scope.set((excluded | {"cookie"}, event_request))
    names_token = _semantic_excluded_headers.set(excluded | {"cookie"})
    try:
        yield
    finally:
        _semantic_excluded_headers.reset(names_token)
        _scan_request_scope.reset(scope_token)


async def _scan_header_item(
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
    lowered_key: str,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if name_is_sensitive(key, sensitive_headers):
        return await _scan_sensitive_header(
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
    if lowered_key in excluded_headers:
        return await _scan_excluded_header_component(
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
    return await _scan_normal_header_component(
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


async def _scan_cookie_joins(
    items: list[tuple[str, str]],
    remainder: _SurfaceRemainder,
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
    # Scanned before the pairs, so padding cannot spend the budget first. A join the
    # budget skips goes into the remainder block like any header value.
    skips = _skip_counter()
    # the first Cookie field's own spelling of the name, as the pair scan logs it
    key = next(name for name, _ in items if name.strip().lower() == "cookie")
    for rejoined in _cookie_values_rejoined(items):
        skipped = skips.count
        with _signature_rows_only_for_cookie():
            hit = await _scan_header_item(
                key,
                _CookieTail(rejoined),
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
                "cookie",
                patterns=patterns,
            )
        if hit is not None:
            return hit
        if skips.count != skipped:
            remainder.add(
                f"{key}: {rejoined}\r\n",
                name_is_sensitive(key, sensitive_headers),
                (key, rejoined),
            )
    return None


def _names_an_internal_host(items: list[tuple[str, str]]) -> bool:
    for key, value in items:
        if key.strip().lower() == "host" and _host_header_names_an_internal_host(value):
            return True
    return False


async def _scan_headers(
    request: GuardRequest,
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
    later_cookie_pairs: list[str] = []
    items = list(_header_items_to_scan(request.headers, later_cookie_pairs))
    internal_host = _names_an_internal_host(items)
    remainder: _SurfaceRemainder | None = None
    if later_cookie_pairs and "cookie" not in operator_excluded_headers:
        remainder = _SurfaceRemainder()
        hit = await _scan_cookie_joins(
            items,
            remainder,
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
    skips = _skip_counter()
    skipped = skips.count
    for key, value in items:
        lowered_key = key.strip().lower()
        if lowered_key in operator_excluded_headers:
            continue
        hit = await _scan_header_item(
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
            lowered_key,
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped:
            skipped = skips.count
            if remainder is None:
                remainder = _SurfaceRemainder()
            remainder.add(
                f"{key}: {value}\r\n",
                name_is_sensitive(key, sensitive_headers),
                (key, value),
            )
    if not remainder:
        return False, "", []
    with _signature_rows_only_for_cookie():
        return await _scan_surface_remainder(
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


def _field_log_value(
    preview_override: str | None, is_sensitive: bool, display: str | None
) -> str | None:
    if preview_override is not None:
        return preview_override
    return "[REDACTED]" if is_sensitive else display


async def _scan_body_field(
    value: str,
    label: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    display: str | None = None,
    context: str = "request_body",
    preview_override: str | None = None,
    sensitive_params: frozenset[str] = frozenset(),
    scan_embedded_json: bool = True,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    is_sensitive = name_is_sensitive(label, sensitive_body_fields)
    log_value: str | LazyPreview | None = _field_log_value(
        preview_override, is_sensitive, display
    )
    if log_value is None:
        log_value = _lazy_display(value, sensitive_params, sensitive_body_fields)
    detected, trigger, threats = await _check_request_component(
        value,
        context,
        label,
        client_ip,
        correlation_id,
        enabled_categories,
        None,
        scan_embedded_json=scan_embedded_json,
        content_preview=log_value,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if not detected:
        return False, "", []
    resolved = _resolve_preview(log_value)
    _log_detected_component(
        resolved if resolved is not None else value,
        label,
        client_ip,
        log_level,
        category=_categories_of(threats),
        patterns=patterns,
    )
    return True, f"Request body field '{mask_name_shapes(label)}': {trigger}", threats


async def _scan_blob_body_leaves(
    raw_body: str,
    excluded_body_fields: frozenset[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    sensitive_params: frozenset[str],
    sensitive_body_fields: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if _JSON_CONTAINER_START(raw_body) is None:
        return None
    with _budget_that_is_never_spent(), _skipping_whole_value_path_rows():
        if excluded_body_fields or _body_field_category_skips.get():
            json_hit = await _scan_escaped_literals_through_exclusions(
                raw_body,
                "request_body",
                client_ip,
                correlation_id,
                enabled_categories,
                excluded_body_fields,
                sensitive_body_fields,
                True,
                sensitive_params,
                patterns=patterns,
            )
        else:
            json_hit = await _scan_string_literals(
                raw_body,
                "request_body",
                client_ip,
                correlation_id,
                enabled_categories,
                sensitive_body_fields,
                True,
                sensitive_params,
                patterns=patterns,
            )
    if json_hit is None or not json_hit[0]:
        return None
    return True, json_hit[1], json_hit[2]


async def _scan_blob_body(
    raw_body: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_params: frozenset[str] = frozenset(),
    sensitive_body_fields: frozenset[str] = frozenset(),
    force_redacted: bool = False,
    excluded_body_fields: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    content_preview: str | LazyPreview = (
        "[REDACTED]"
        if force_redacted
        else LazyPreview(
            lambda: redact_blob_preview_for_display(
                raw_body, sensitive_params, sensitive_body_fields
            )
        )
    )
    leaf_hit = await _scan_blob_body_leaves(
        raw_body,
        excluded_body_fields,
        enabled_categories,
        client_ip,
        correlation_id,
        sensitive_params,
        sensitive_body_fields,
        patterns=patterns,
    )
    if leaf_hit is not None:
        _log_detected_component(
            _resolve_preview(content_preview) or "",
            "request body",
            client_ip,
            log_level,
            category=_categories_of(leaf_hit[2]),
            patterns=patterns,
        )
        return leaf_hit
    with _budget_that_is_never_spent():
        detected, trigger, threats = await _check_request_component(
            raw_body,
            "request_body",
            "request body",
            client_ip,
            correlation_id,
            enabled_categories,
            log_level,
            scan_embedded_json=False,
            content_preview=content_preview,
            patterns=patterns,
        )
    if detected:
        return True, f"Request body: {trigger}", threats
    return False, "", []


async def _scan_request_body_in_budget(
    raw_body: str | bytes,
    content_type: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    lowered = content_type.lower()
    is_form = "application/x-www-form-urlencoded" in lowered
    if not is_form and "multipart/form-data" in lowered:
        return await _scan_multipart_body_in_budget(
            raw_body,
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
    if isinstance(raw_body, bytes):
        raw_body = raw_body.decode("utf-8", errors="surrogateescape")
    if is_form:
        return await _scan_form_body(
            raw_body,
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )
    if "json" in lowered:
        json_hit = await _scan_json_content(
            raw_body,
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )
        if json_hit is not None:
            return json_hit
    return await _scan_blob_body(
        raw_body,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_params,
        sensitive_body_fields,
        excluded_body_fields=frozenset(excluded_body_fields),
        patterns=patterns,
    )


async def _scan_request_body(
    raw_body: str | bytes,
    content_type: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    """A direct call is bounded by its own default scan budget."""
    with _scan_value_budget(_DEFAULT_MAX_SCAN_VALUES, patterns=patterns):
        return await _scan_request_body_in_budget(
            raw_body,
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
