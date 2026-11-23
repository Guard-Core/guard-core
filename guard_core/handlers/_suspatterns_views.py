import re
import time

from guard_core._utils.detection_scan import (
    _scan_time_budget_exhausted,
    _whole_value_rows_only,
)
from guard_core.detection_engine import ContentPreprocessor, truncation
from guard_core.detection_engine.binary_prefix import (
    build_binary_prefix,
    span_is_binary_dense,
)
from guard_core.detection_engine.encoding_decoders import (
    decode_overlong_utf8_percent_runs,
    decode_percent_u_escapes,
    percent_decode,
    repair_lost_overlong_bytes,
)
from guard_core.handlers._suspatterns_applicable import (
    BACKUP_TILDE_RAW_VIEW,
    _category_disabled,
    backup_tilde_raw_view_applies,
)
from guard_core.handlers._suspatterns_regex import (
    _build_regex_threat,
    _resolve_pattern_weight,
    _sanitize_for_reporting,
    _SusPatternsRegexMixin,
    _validator_context,
)
from guard_core.handlers._suspatterns_sources import (
    _DEFAULT_MAX_SCAN_LENGTH,
    _PATH_TRAVERSAL_DECODED_SHAPE_RE,
    _count_path_traversal_shapes,
    _regex_anomaly,
)
from guard_core.handlers._suspatterns_ssrf_floor import (
    FLOOR_CATEGORY,
    FLOOR_ROWS,
    floor_matches,
)
from guard_core.handlers._suspatterns_state import _DetectionState
from guard_core.handlers._suspatterns_whole_value_rows import row_needs_the_whole_value

_LEGACY_PATH_TRAVERSAL_DECODE_MAX_ITERATIONS = 8
_LEGACY_PATH_TRAVERSAL_PREPROCESSOR = ContentPreprocessor()
_NUL_TEXT_MARKERS = ("%00", "\\u0000", "\\x00")
# U+FFFD, or an overlong lead byte the engine surrogate-escaped from a raw body
_LOST_BYTE_MARKERS = (
    "\ufffd",
    "\udcc0",
    "\udcc1",
    "\udce0",
    "\udcf0",
    "\udcf8",
    "\udcfc",
)
_DELETED_CONTROL_CHARS = frozenset(
    chr(code) for code in range(32) if code not in (9, 10, 13)
)


def _legacy_decode_path_traversal_view(normalized_content: str) -> str:
    decoded = normalized_content
    for _ in range(_LEGACY_PATH_TRAVERSAL_DECODE_MAX_ITERATIONS):
        previous = decoded
        decoded = decode_overlong_utf8_percent_runs(decoded)
        decoded = percent_decode(decoded, errors="ignore")
        decoded = decode_percent_u_escapes(decoded)
        decoded = _LEGACY_PATH_TRAVERSAL_PREPROCESSOR.normalize_unicode(decoded)
        if decoded == previous:
            break
    return _LEGACY_PATH_TRAVERSAL_PREPROCESSOR.remove_null_bytes(decoded)


def _traversal_shape_beyond_raw(
    raw_view: str, decoded_view: str
) -> re.Match[str] | None:
    """The first ``..`` and separator of the decoded view when it holds more of
    them than the raw view, or ``None``. A shape in a binary-dense span of a view
    that had lost bytes does not count. No list of matches is built."""
    raw_count = _count_path_traversal_shapes(raw_view)
    if not any(map(decoded_view.__contains__, _LOST_BYTE_MARKERS)):
        if _count_path_traversal_shapes(decoded_view) > raw_count:
            return _PATH_TRAVERSAL_DECODED_SHAPE_RE.search(decoded_view)
        return None
    repaired = repair_lost_overlong_bytes(decoded_view)
    binary_prefix = build_binary_prefix(repaired)
    first_match = None
    counted = 0
    for found in _PATH_TRAVERSAL_DECODED_SHAPE_RE.finditer(repaired):
        if span_is_binary_dense(binary_prefix, found.start(), found.end()):
            continue
        first_match = first_match or found
        counted += 1
        if counted > raw_count:
            return first_match
    return None


def _backup_tilde_row_can_match(view: str, enabled_categories: set[str] | None) -> bool:
    """The backup-tilde row matches a whole value, a path with no space inside: a view
    without a ``~``, or with a space between its ends, cannot match it."""
    return (
        "~" in view
        and " " not in view.strip()
        and not _category_disabled("sensitive_file", enabled_categories)
    )


class _SusPatternsViewsMixin(_SusPatternsRegexMixin):
    async def _check_raw_view_patterns(
        self,
        content: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        state: _DetectionState,
        preprocessor: ContentPreprocessor,
    ) -> tuple[list[dict], list[str], list[str]]:
        """The raw view's pass (the caller has the ``preprocessor``: legacy detection
        has no raw view)."""
        raw_view_content = await preprocessor.preprocess_signal_preserving_yielding(
            content
        )
        return await self._check_regex_patterns(
            raw_view_content,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state=state,
            # the cheap tests first: a value without a backslash and a `~` (nearly
            # every value) costs two `in` tests, and both are necessary for applies
            raw_view_only=(
                BACKUP_TILDE_RAW_VIEW
                if "\\" in raw_view_content
                and "~" in raw_view_content
                and backup_tilde_raw_view_applies(raw_view_content)
                else True
            ),
            nul_tail_rows=(
                not _DELETED_CONTROL_CHARS.isdisjoint(raw_view_content)
                or any(map(raw_view_content.__contains__, _NUL_TEXT_MARKERS))
            ),
        )

    async def _check_decoded_view_path_traversal(
        self,
        processed_content: str,
        content: str,
        context: str,
        enabled_categories: set[str] | None,
        state: _DetectionState,
    ) -> dict[str, str | float] | None:
        if (
            enabled_categories is not None
            and "path_traversal" not in enabled_categories
        ):
            return None

        pattern_start = time.monotonic()
        preprocessor = state.preprocessor
        if preprocessor:
            raw_view_content = await preprocessor.preprocess_signal_preserving_yielding(
                content
            )
            decoded_view_content = processed_content
        else:
            max_length = getattr(
                self._scan_config(),
                "detection_max_content_length",
                _DEFAULT_MAX_SCAN_LENGTH,
            )
            raw_view_content = _LEGACY_PATH_TRAVERSAL_PREPROCESSOR.normalize_unicode(
                content[:max_length]
            )
            decoded_view_content = _legacy_decode_path_traversal_view(raw_view_content)

        match = _traversal_shape_beyond_raw(raw_view_content, decoded_view_content)
        if match is None:
            return None

        return {
            "type": "regex",
            "pattern": _PATH_TRAVERSAL_DECODED_SHAPE_RE.pattern,
            "match": _sanitize_for_reporting(match.group()),
            "position": match.start(),
            "execution_time": time.monotonic() - pattern_start,
            "category": "path_traversal",
            "weight": _resolve_pattern_weight(
                _PATH_TRAVERSAL_DECODED_SHAPE_RE.pattern, "path_traversal"
            ),
        }

    async def _check_lost_overlong_bytes_view_patterns(
        self,
        processed_content: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        state: _DetectionState,
    ) -> tuple[list[dict], list[str], list[str]]:
        if not state.preprocessor:
            return [], [], []
        repaired_view = repair_lost_overlong_bytes(processed_content)
        if repaired_view == processed_content:
            return [], [], []
        return await self._check_regex_patterns(
            repaired_view,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state=state,
            raw_view_only=False,
        )

    async def _check_url_decoded_view_patterns(
        self,
        content: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        state: _DetectionState,
        *,
        precomputed_decoded: str | None = None,
        precomputed_decode_budget_exhausted: bool = False,
    ) -> tuple[list[dict], list[str], list[str], bool]:
        preprocessor = state.preprocessor
        if not preprocessor:
            return [], [], [], False

        if precomputed_decoded is not None:
            url_decoded_view_content = await truncation.truncate_safely_yielding(
                preprocessor, precomputed_decoded
            )
            decode_budget_exhausted_flag = precomputed_decode_budget_exhausted
        else:
            decode_budget_exhausted: list[bool] = [False]
            url_decoded_view_content = (
                await preprocessor.preprocess_url_decoded_newline_preserving(
                    content, decode_budget_exhausted
                )
            )
            decode_budget_exhausted_flag = decode_budget_exhausted[0]

        threats, matched, timeouts = await self._check_regex_patterns(
            url_decoded_view_content,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state=state,
            url_decoded_view_only=True,
        )
        return threats, matched, timeouts, decode_budget_exhausted_flag

    async def _comment_dropped_view(
        self,
        precomputed_decoded: str | None,
        processed_content: str,
        state: _DetectionState,
    ) -> str | None:
        preprocessor = state.preprocessor
        if not preprocessor or precomputed_decoded is None:
            return None
        return await preprocessor.preprocess_comment_dropped_view_yielding(
            precomputed_decoded, processed_content
        )

    async def _v440_scan_view(
        self,
        precomputed_decoded: str | None,
        processed_content: str,
        state: _DetectionState,
    ) -> str:
        """The text 4.4.0 scanned: ``processed_content`` unless the decoded text has
        a comment marker, which 4.4.0 rewrote before it collapsed whitespace."""
        preprocessor = state.preprocessor
        if not preprocessor or precomputed_decoded is None:
            return processed_content
        view = await preprocessor.preprocess_comment_dropped_view_yielding(
            precomputed_decoded,
            processed_content,
            preprocessor.rewrite_sql_comments_as_v440,
        )
        return processed_content if view is None else view

    async def _check_comment_dropped_view_patterns(
        self,
        dropped_view: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        state: _DetectionState,
    ) -> tuple[list[dict], list[str], list[str]]:
        if enabled_categories is not None and "sqli" not in enabled_categories:
            return [], [], []

        return await self._check_regex_patterns(
            dropped_view,
            ip_address,
            correlation_id,
            context,
            {"sqli"},
            state=state,
            raw_view_only=False,
        )

    async def _check_backup_tilde_in_view(
        self,
        regex_threats: list[dict],
        matched_patterns: list[str],
        timeouts: list[str],
        view: str,
        ip_address: str,
        correlation_id: str | None,
        context: str,
        enabled_categories: set[str] | None,
        state: _DetectionState,
    ) -> tuple[list[dict], list[str]]:
        """``regex_threats`` and ``matched_patterns`` plus the backup-tilde row's on
        the text 4.4.0 scanned, once its comment rewrite changed the text:
        ``#100.64.0.1~`` is flagged as on 4.4.0, and no other row reads that view. A
        match the request already holds is not added again; the row's timeouts join
        ``timeouts`` in place."""
        if not _backup_tilde_row_can_match(view, enabled_categories):
            return regex_threats, matched_patterns
        threats, matched, new_timeouts = await self._check_regex_patterns(
            view,
            ip_address,
            correlation_id,
            context,
            {"sensitive_file"},
            state=state,
            raw_view_only=BACKUP_TILDE_RAW_VIEW,
        )
        held = {
            (threat.get("pattern"), threat.get("match")) for threat in regex_threats
        }
        fresh = [
            (threat, pattern)
            for threat, pattern in zip(threats, matched, strict=True)
            if (threat.get("pattern"), threat.get("match")) not in held
        ]
        timeouts.extend(t for t in new_timeouts if t not in timeouts)
        return (
            regex_threats + [threat for threat, _ in fresh],
            matched_patterns + [pattern for _, pattern in fresh],
        )

    async def _check_short_base64_additive_view_patterns(
        self,
        content: str,
        ip_address: str,
        context: str,
        correlation_id: str | None,
        enabled_categories: set[str] | None,
        state: _DetectionState,
        floor_views: list[str],
    ) -> tuple[list[dict], list[str], list[str]]:
        preprocessor = state.preprocessor
        if not preprocessor:
            return [], [], []

        additive_view_content = (
            await preprocessor.preprocess_short_base64_additive_view_yielding(content)
        )
        if not additive_view_content:
            return [], [], []

        floor_views.append(additive_view_content)
        return await self._check_regex_patterns(
            additive_view_content,
            ip_address,
            correlation_id,
            context,
            enabled_categories,
            state=state,
        )

    async def _with_ssrf_floor(
        self,
        regex_threats: list[dict],
        matched_patterns: list[str],
        timeouts: list[str],
        floor_views: list[str],
        decoded: str | None,
        processed: str,
        ip_address: str,
        correlation_id: str | None,
        context: str,
        enabled_categories: set[str] | None,
        state: _DetectionState,
    ) -> tuple[list[dict], list[str]]:
        """``regex_threats`` and ``matched_patterns`` plus the floor's, unless the
        request is flagged already. The text 4.4.0 scanned, built once per request, is
        ``floor_views[0]`` (the caller starts it as the processed text; it is also the
        length ``processed_length`` reports). 4.4.0 searched its SSRF rows on that
        text, never on the unstripped view this engine adds. When its comment rewrite
        changed the text, the backup-tilde row also reads it (``#100.64.0.1~`` is
        flagged as on 4.4.0) and ``timeouts`` takes its own."""
        view = await self._v440_scan_view(decoded, processed, state)
        if view is not processed:
            floor_views[0] = view
            regex_threats, matched_patterns = await self._check_backup_tilde_in_view(
                regex_threats,
                matched_patterns,
                timeouts,
                view,
                ip_address,
                correlation_id,
                context,
                enabled_categories,
                state,
            )
        if _regex_anomaly(regex_threats) >= state.threat_score_threshold:
            return regex_threats, matched_patterns
        threats, matched = self._ssrf_floor_threats(
            floor_views, context, enabled_categories
        )
        return regex_threats + threats, matched_patterns + matched

    def _ssrf_floor_threats(
        self,
        views: list[str],
        context: str,
        enabled_categories: set[str] | None,
    ) -> tuple[list[dict], list[str]]:
        """The threats v4.4.0's five SSRF rows find on ``views``, one per row and
        view, in v4.4.0's order. A category filter that drops ``ssrf`` (a Referer
        under an internal Host, an operator-listed header) drops the floor too, and
        a unit pass of the whole-value rows runs only the rows anchored to a value."""
        if enabled_categories is not None and FLOOR_CATEGORY not in enabled_categories:
            return [], []
        validator_context = _validator_context(
            context, self._normalize_context(context)
        )
        whole_value_only = _whole_value_rows_only.get()
        start = time.monotonic()
        threats: list[dict] = []
        matched: list[str] = []
        for view in views:
            for row in FLOOR_ROWS:
                if whole_value_only and not row_needs_the_whole_value(
                    row[0].pattern, frozenset()
                ):
                    continue
                if _scan_time_budget_exhausted():
                    return threats, matched
                for match in floor_matches(row, view):
                    threat = _build_regex_threat(
                        row[0], match, FLOOR_CATEGORY, start, validator_context
                    )
                    if threat:
                        threats.append(threat)
                        matched.append(row[0].pattern)
                        break
        return threats, matched
