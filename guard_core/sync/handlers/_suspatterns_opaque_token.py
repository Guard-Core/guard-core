import contextvars
import re

from guard_core._lazy_patterns import LazyPatterns, module_attribute_lookup
from guard_core.sync.handlers._suspatterns_pattern_table import (
    _PICKLE_LITERAL_BUILTIN_ROW,
    _PICKLE_LITERAL_POSIX_ROW,
    _PICKLE_LITERAL_SUBPROCESS_ROW,
    _RECON_VPN_PANEL_ROW,
)

# A value that is one base64url run, or several joined by "." (JWS, JWT, JWE) or "~"
# (SD-JWT disclosures), with a segment of at least this many characters is an opaque
# token: its "-" and "_" are alphabet characters, not word boundaries. The pre-check on
# the length is a necessary condition of the segment rule. A host name is not a token,
# and neither is a value whose longest segment is single-case: a random token segment
# lacks one case with probability about 2e-5 at 22 characters and 2e-10 at 43, a
# lowercase slug or host name nearly always does.
OPAQUE_TOKEN_SEGMENT_LENGTH = 22
_DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_PATTERNS = LazyPatterns(
    {
        "TOKEN_RE": (r"[A-Za-z0-9_-]+(?:[.~][A-Za-z0-9_-]*)*", 0),
        "LONG_SEGMENT_RE": (rf"[A-Za-z0-9_-]{{{OPAQUE_TOKEN_SEGMENT_LENGTH}}}", 0),
        "HOST_NAME_RE": (
            rf"(?:{_DNS_LABEL}\.)+(?:[A-Za-z]{{2,63}}|[xX][nN]--[A-Za-z0-9-]{{1,59}})\.?",
            0,
        ),
        "SEGMENT_SPLIT_RE": (r"[.~]", 0),
        "UPPER_RE": (r"[A-Z]", 0),
        "LOWER_RE": (r"[a-z]", 0),
    }
)
__getattr__ = module_attribute_lookup(_PATTERNS)

_TOKEN_LETTERS = ("-", "_")
OPAQUE_TOKEN_WORD_SOURCES = frozenset(
    {
        _RECON_VPN_PANEL_ROW,
        _PICKLE_LITERAL_BUILTIN_ROW,
        _PICKLE_LITERAL_SUBPROCESS_ROW,
        _PICKLE_LITERAL_POSIX_ROW,
    }
)


def _is_dns_host_name(value: str) -> bool:
    return "." in value and _PATTERNS["HOST_NAME_RE"].fullmatch(value) is not None


def _longest_segment_holds_both_cases(value: str) -> bool:
    longest = max(_PATTERNS["SEGMENT_SPLIT_RE"].split(value), key=len)
    return (
        _PATTERNS["UPPER_RE"].search(longest) is not None
        and _PATTERNS["LOWER_RE"].search(longest) is not None
    )


def is_opaque_token(value: str) -> bool:
    return (
        len(value) >= OPAQUE_TOKEN_SEGMENT_LENGTH
        and _PATTERNS["TOKEN_RE"].fullmatch(value) is not None
        and _PATTERNS["LONG_SEGMENT_RE"].search(value) is not None
        and not _is_dns_host_name(value)
        and _longest_segment_holds_both_cases(value)
    )


class ScannedValue:
    """The value a scan is judging and what is known of it: whether it is one opaque
    token, and the verdict of each word bordered by a token letter, asked once."""

    __slots__ = ("text", "_is_token", "_bordered")

    def __init__(self, text: str) -> None:
        self.text = text
        self._is_token: bool | None = None
        self._bordered: dict[str, bool] = {}

    def holds_bordered_word_of_a_token(self, bordered: str) -> bool:
        known = self._bordered.get(bordered)
        if known is None:
            if self._is_token is None:
                self._is_token = is_opaque_token(self.text)
            known = self._bordered[bordered] = self._is_token and bordered in self.text
        return known


_scanned_value: contextvars.ContextVar[str | ScannedValue] = contextvars.ContextVar(
    "guard_core_scanned_value", default=""
)


def enter_scanned_value(text: str) -> contextvars.Token[str | ScannedValue]:
    return _scanned_value.set(text)


def leave_scanned_value(token: contextvars.Token[str | ScannedValue]) -> None:
    _scanned_value.reset(token)


def opaque_token_word_is_cleared(pattern: re.Pattern, match: re.Match) -> bool:
    """A probe word or pickle literal that a ``-`` or ``_`` borders, in text the scanned
    value spells verbatim, when that value is one opaque token.

    A view that decoded part of the value shows the decoded text, which the token's
    own characters never spell: it is not cleared here."""
    if pattern.pattern not in OPAQUE_TOKEN_WORD_SOURCES:
        return False
    view = match.string
    start, end = match.span()
    left = view[start - 1 : start]
    right = view[end : end + 1]
    if left not in _TOKEN_LETTERS and right not in _TOKEN_LETTERS:
        return False
    scanned = _scanned_value.get()
    if isinstance(scanned, str):
        scanned = ScannedValue(scanned)
        _scanned_value.set(scanned)
    return scanned.holds_bordered_word_of_a_token(left + match.group() + right)
