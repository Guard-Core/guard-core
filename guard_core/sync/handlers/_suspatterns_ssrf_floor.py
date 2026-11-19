"""v4.4.0's five SSRF rows, kept as a floor under the URL host check.

The host check reads a URL host once and judges it, and it is meant to flag at least
every address v4.4.0 flagged. The floor makes that a property of the engine and not of
the host check's spellings: the five rows v4.4.0 shipped are compiled here with its
flags and searched on the views v4.4.0 searched them on, after the host check and only
while the request is not yet flagged. The rows are linear (each ends at a space, a
slash or an ``@``), so the floor costs one pass per row and view. Nothing here is a
new rule: a request the floor flags is a request v4.4.0 flagged.
"""

import re
from collections.abc import Iterator

from guard_core._builtin_import_table import IMPORT_COMPILED_TABLE
from guard_core.sync.handlers._suspatterns_ldap_ipv4 import (
    _legacy_ipv4_match_is_blocked,
)

FLOOR_CATEGORY = "ssrf"
# The import table compiles this row already (IGNORECASE); it has no ^ or $, so the
# floor's MULTILINE changes nothing and the floor shares the table's object.
_FILE_SCHEME_ROW = r"(?:file|dict|gopher|jar|tftp)://[^\s]+"

_INTERNAL_HOST_ROW = (
    r"(?:^|\s|/)(?:(?<=://)[^\s/@]*@)?(?:localhost\.?|127\.0\.0\.1|0\.0\.0\.0"
    r"|\[::(?:\d*)\]|\[::ffff:127\.0\.0\.1\]|169\.254(?:\.\d{1,3}){2}"
    r"|192\.168(?:\.\d{1,3}){2}|10(?:\.\d{1,3}){3}"
    r"|172\.(?:1[6-9]|2[0-9]|3[01])(?:\.\d{1,3}){2}|metadata\.google\.internal"
    r"|metadata\.goog|100\.100\.100\.200)(?::\d+)?(?:\s|$|/)"
)
_LEGACY_PART = r"(?:0[xX][0-9a-fA-F]+|0[0-7]+|[1-9]\d*|0)"
_LEGACY_NUMERIC_HOST_ROW = (
    r"://(?:[^/@\s]*@)?(" + _LEGACY_PART + r"(?:\." + _LEGACY_PART + r"){0,3})"
    r"(?=[:/\s]|$)"
)

# (source, whether the match must also be a blocked legacy IPv4 literal)
_FLOOR_SOURCES: tuple[tuple[str, bool], ...] = (
    (_INTERNAL_HOST_ROW, False),
    (_LEGACY_NUMERIC_HOST_ROW, True),
    (_FILE_SCHEME_ROW, False),
    (r"://[^/\s@]*@[^/\s@]*@", False),
    (r"://(?:metadata|instance-data)(?::\d+)?(?:/|\s|$)", False),
)
_FLAGS = re.IGNORECASE | re.MULTILINE
FLOOR_ROWS: tuple[tuple[re.Pattern[str], bool], ...] = tuple(
    (
        IMPORT_COMPILED_TABLE[source]
        if source == _FILE_SCHEME_ROW
        else re.compile(source, _FLAGS),
        numeric,
    )
    for source, numeric in _FLOOR_SOURCES
)


def floor_matches(
    row: tuple[re.Pattern[str], bool], view: str
) -> Iterator[re.Match[str]]:
    """The matches of one floor row v4.4.0 accepted: the numeric row only counts a
    literal that decodes into its blocked networks."""
    pattern, numeric = row
    for match in pattern.finditer(view):
        if not numeric or _legacy_ipv4_match_is_blocked(match):
            yield match
