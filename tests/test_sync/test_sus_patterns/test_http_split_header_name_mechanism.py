from guard_core.sync.handlers._suspatterns_applicable import (
    HTTP_SPLIT_ANY_NAME,
    HTTP_SPLIT_LISTED_NAMES,
    HTTP_SPLIT_NO_ROWS,
    _applicable_cache_key,
    _pattern_should_be_skipped,
)
from guard_core.sync.handlers._suspatterns_lazy_rows import _SourceRow
from guard_core.sync.handlers._suspatterns_recall_rows import (
    _HTTP_SPLIT_ANY_HEADER_NAME_DECODED_RE,
    _HTTP_SPLIT_ANY_HEADER_NAME_RE,
    _HTTP_SPLIT_CRLF_DECODED_RE,
)
from guard_core.sync.handlers._suspatterns_sources import _HTTP_SPLIT_CRLF_RE


def _skipped_in_a_body(source: str, http_split_rule: str) -> bool:
    return _pattern_should_be_skipped(
        _SourceRow(source),
        frozenset({"header", "url_path"}),
        "http_split",
        raw_view_only=None,
        skip_filter=True,
        normalized_context="request_body",
        enabled_categories=None,
        http_split_rule=http_split_rule,
    )


def test_the_any_name_rows_are_skipped_outside_header_and_path_scope() -> None:
    for source in (
        _HTTP_SPLIT_ANY_HEADER_NAME_RE,
        _HTTP_SPLIT_ANY_HEADER_NAME_DECODED_RE,
    ):
        assert _skipped_in_a_body(source, HTTP_SPLIT_LISTED_NAMES) is True
        assert _skipped_in_a_body(source, HTTP_SPLIT_NO_ROWS) is True
        assert _skipped_in_a_body(source, HTTP_SPLIT_ANY_NAME) is False


def test_the_listed_names_rows_stay_except_in_a_joined_remainder_block() -> None:
    for source in (_HTTP_SPLIT_CRLF_RE, _HTTP_SPLIT_CRLF_DECODED_RE):
        assert _skipped_in_a_body(source, HTTP_SPLIT_ANY_NAME) is False
        assert _skipped_in_a_body(source, HTTP_SPLIT_LISTED_NAMES) is False
        assert _skipped_in_a_body(source, HTTP_SPLIT_NO_ROWS) is True


def test_the_applicable_cache_keeps_the_scopes_apart() -> None:
    args = (None, None, True, "unknown", None, False)
    keys = {
        _applicable_cache_key(*args, rule)
        for rule in (HTTP_SPLIT_ANY_NAME, HTTP_SPLIT_LISTED_NAMES, HTTP_SPLIT_NO_ROWS)
    }
    assert len(keys) == 3
