"""The floor's source strings, read without importing the import table.

The row generator reads TABLE_FLOOR_SOURCES from this file alone, because the floor
indexes the import table at import and the table is what the generator rewrites.
"""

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

# (source, whether the match must also be a blocked legacy IPv4 literal, whether the
# floor takes the import table's object). Only a row with no ^ or $ may be shared: the
# floor's MULTILINE changes nothing there, and the table compiles with IGNORECASE only.
FLOOR_SOURCES: tuple[tuple[str, bool, bool], ...] = (
    (_INTERNAL_HOST_ROW, False, False),
    (_LEGACY_NUMERIC_HOST_ROW, True, False),
    (_FILE_SCHEME_ROW, False, True),
    (r"://[^/\s@]*@[^/\s@]*@", False, False),
    (r"://(?:metadata|instance-data)(?::\d+)?(?:/|\s|$)", False, False),
)
TABLE_FLOOR_SOURCES: tuple[str, ...] = tuple(
    source for source, _numeric, shared in FLOOR_SOURCES if shared
)
