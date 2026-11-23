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
from guard_core._ssrf_floor_sources import FLOOR_SOURCES
from guard_core.sync.handlers._suspatterns_ldap_ipv4 import (
    _legacy_ipv4_match_is_blocked,
)

FLOOR_CATEGORY = "ssrf"
_FLAGS = re.IGNORECASE | re.MULTILINE
FLOOR_ROWS: tuple[tuple[re.Pattern[str], bool], ...] = tuple(
    (
        IMPORT_COMPILED_TABLE[source] if shared else re.compile(source, _FLAGS),
        numeric,
    )
    for source, numeric, shared in FLOOR_SOURCES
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
