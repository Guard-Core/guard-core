import re
from collections.abc import Sequence
from typing import Literal
from urllib.parse import unquote

from guard_core.sync.handlers._suspatterns_lazy_rows import PatternRow, PatternSource
from guard_core.sync.handlers._suspatterns_pattern_table import (
    _EDITOR_BACKUP_TILDE_ROW,
    DETECTION_NUL_TAIL_RAW_VIEW_PATTERN_SOURCES,
    DETECTION_RECON_RAW_VIEW_PATTERN_SOURCES,
)
from guard_core.sync.handlers._suspatterns_shell_sources import (
    DETECTION_ANY_HEADER_NAME_PATTERN_SOURCES,
    DETECTION_FILE_CONTENT_HTTP_SPLIT_PATTERN_SOURCES,
    DETECTION_LISTED_HTTP_SPLIT_PATTERN_SOURCES,
    DETECTION_RAW_VIEW_PATTERN_SOURCES,
    DETECTION_URL_DECODED_VIEW_PATTERN_SOURCES,
)

HTTP_SPLIT_ANY_NAME = "any header name"
HTTP_SPLIT_LISTED_NAMES = "listed names"
HTTP_SPLIT_NO_ROWS = "no http_split rows"
HTTP_SPLIT_FILE_CONTENT = "file part content"

_RAW_COMMENT_MARKER_RE = re.compile(r"--|#")

# `raw_view_only` for the raw pass that also runs the backup-tilde row (a cache key of
# its own, so the pass costs no extra argument)
BACKUP_TILDE_RAW_VIEW: Literal["backup_tilde"] = "backup_tilde"
RawViewOnly = bool | Literal["backup_tilde"] | None


def backup_tilde_raw_view_applies(content: str) -> bool:
    """Whether the raw view runs the backup-tilde row. v4.4.0 read a backslash backup
    value in its processed view, which its comment strip (_strip_sql_comments, `--` and
    `#` become spaces, after decoding) and trim leave whole only when no space is left
    inside the value."""
    if "\\" not in content or "~" not in content:
        return False
    stripped = _RAW_COMMENT_MARKER_RE.sub(" ", unquote(content)).strip()
    return " " not in stripped


def backup_tilde_raw_view_for(raw_view_only: bool | None, content: str) -> bool:
    return raw_view_only is True and backup_tilde_raw_view_applies(content)


def _excluded_from_raw_only(
    raw: bool, url_decoded: bool, recon_raw: bool, nul_tail: bool
) -> bool:
    return url_decoded or not (raw or recon_raw or nul_tail)


def _pattern_excluded_from_view(
    pattern: PatternSource,
    raw_view_only: RawViewOnly,
    url_decoded_view_only: bool | None = None,
    nul_tail_rows: bool = False,
) -> bool:
    is_raw_view_pattern = pattern.pattern in DETECTION_RAW_VIEW_PATTERN_SOURCES
    is_url_decoded_view_pattern = (
        pattern.pattern in DETECTION_URL_DECODED_VIEW_PATTERN_SOURCES
    )
    is_recon_raw_view_pattern = (
        pattern.pattern in DETECTION_RECON_RAW_VIEW_PATTERN_SOURCES
    )
    if raw_view_only:
        return _excluded_from_raw_only(
            is_raw_view_pattern
            or (
                raw_view_only == BACKUP_TILDE_RAW_VIEW
                and pattern.pattern == _EDITOR_BACKUP_TILDE_ROW
            ),
            is_url_decoded_view_pattern,
            is_recon_raw_view_pattern,
            nul_tail_rows
            and pattern.pattern in DETECTION_NUL_TAIL_RAW_VIEW_PATTERN_SOURCES,
        )
    if url_decoded_view_only is True:
        return is_raw_view_pattern or not is_url_decoded_view_pattern
    return raw_view_only is False and (
        is_raw_view_pattern or is_url_decoded_view_pattern
    )


def _category_disabled(category: str, enabled_categories: set[str] | None) -> bool:
    return (
        enabled_categories is not None
        and category != "custom"
        and category not in enabled_categories
    )


def _http_split_row_skipped(source: str, rule: str) -> bool:
    if source in DETECTION_FILE_CONTENT_HTTP_SPLIT_PATTERN_SOURCES:
        return rule != HTTP_SPLIT_FILE_CONTENT
    return rule != HTTP_SPLIT_ANY_NAME and (
        source in DETECTION_ANY_HEADER_NAME_PATTERN_SOURCES
        or (
            rule != HTTP_SPLIT_LISTED_NAMES
            and source in DETECTION_LISTED_HTTP_SPLIT_PATTERN_SOURCES
        )
    )


def _pattern_should_be_skipped(
    pattern: PatternSource,
    contexts: frozenset[str],
    category: str,
    *,
    raw_view_only: RawViewOnly,
    skip_filter: bool,
    normalized_context: str,
    enabled_categories: set[str] | None,
    url_decoded_view_only: bool | None = None,
    nul_tail_rows: bool = False,
    http_split_rule: str = HTTP_SPLIT_ANY_NAME,
) -> bool:
    if _pattern_excluded_from_view(
        pattern, raw_view_only, url_decoded_view_only, nul_tail_rows
    ):
        return True
    if _http_split_row_skipped(pattern.pattern, http_split_rule):
        return True
    if not skip_filter and normalized_context not in contexts:
        return True
    return _category_disabled(category, enabled_categories)


_APPLICABLE_PATTERN_CACHE_MAX_ENTRIES = 256
_applicable_pattern_cache: dict[
    tuple[object, ...],
    tuple[
        list[PatternRow],
        list[PatternRow],
        bool,
    ],
] = {}


def _applicable_cache_key(
    raw_view_only: RawViewOnly,
    url_decoded_view_only: bool | None,
    skip_filter: bool,
    normalized_context: str,
    enabled_categories: set[str] | None,
    nul_tail_rows: bool,
    http_split_rule: str = HTTP_SPLIT_ANY_NAME,
) -> tuple[object, ...]:
    return (
        http_split_rule,
        nul_tail_rows,
        raw_view_only,
        url_decoded_view_only,
        skip_filter,
        normalized_context,
        None if enabled_categories is None else frozenset(enabled_categories),
    )


def _tail_was_skipped(
    all_patterns: Sequence[PatternRow],
    applicable: Sequence[PatternRow],
) -> bool:
    return bool(all_patterns) and (
        not applicable or applicable[-1] is not all_patterns[-1]
    )


def _applicable_patterns(
    all_patterns: Sequence[PatternRow],
    *,
    raw_view_only: RawViewOnly,
    url_decoded_view_only: bool | None,
    skip_filter: bool,
    normalized_context: str,
    enabled_categories: set[str] | None,
    nul_tail_rows: bool = False,
    http_split_rule: str = HTTP_SPLIT_ANY_NAME,
) -> tuple[list[PatternRow], bool]:
    key = _applicable_cache_key(
        raw_view_only,
        url_decoded_view_only,
        skip_filter,
        normalized_context,
        enabled_categories,
        nul_tail_rows,
        http_split_rule,
    )
    cached = _applicable_pattern_cache.get(key)
    if cached is not None and cached[0] == all_patterns:
        return cached[1], cached[2]
    applicable = [
        row
        for row in all_patterns
        if not _pattern_should_be_skipped(
            row[0],
            row[1],
            row[2],
            raw_view_only=raw_view_only,
            skip_filter=skip_filter,
            normalized_context=normalized_context,
            enabled_categories=enabled_categories,
            url_decoded_view_only=url_decoded_view_only,
            nul_tail_rows=nul_tail_rows,
            http_split_rule=http_split_rule,
        )
    ]
    skipped_tail = _tail_was_skipped(all_patterns, applicable)
    if len(_applicable_pattern_cache) >= _APPLICABLE_PATTERN_CACHE_MAX_ENTRIES:
        _applicable_pattern_cache.clear()
    _applicable_pattern_cache[key] = (list(all_patterns), applicable, skipped_tail)
    return applicable, skipped_tail
