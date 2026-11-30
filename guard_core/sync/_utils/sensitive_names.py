import re
from collections.abc import Collection
from functools import lru_cache
from urllib.parse import quote, unquote

from guard_core._lazy_patterns import LazyPatterns, module_attribute_lookup
from guard_core.sync._utils.pair_value_scan import _bounded_percent_decode

SENSITIVE_NAME_TOKENS: frozenset[str] = frozenset(
    {"pass", "pwd", "token", "secret", "session", "sid", "auth", "key", "otp"}
)

SENSITIVE_COMPOUND_NAMES: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "passcode",
        "authorization",
        "apikey",
        "sessionid",
    }
)

_NAME_PARTS = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")


@lru_cache(maxsize=1024)
def has_sensitive_name_token(name: str) -> bool:
    for part in _NAME_PARTS.findall(name):
        lowered = part.lower()
        if lowered in SENSITIVE_NAME_TOKENS or lowered in SENSITIVE_COMPOUND_NAMES:
            return True
    return False


_PLAIN_NAME = re.compile(r"[\w.\-]+")


def name_is_sensitive(name: str, names: Collection[str]) -> bool:
    stripped = name.strip()
    if stripped.lower() in names:
        return True
    return _PLAIN_NAME.fullmatch(stripped) is not None and has_sensitive_name_token(
        stripped
    )


# One literal prefix per family, so the scan stays linear in the text length.
_CREDENTIAL_RUN_SOURCE = (
    r"(?<![A-Za-z0-9])(?:"
    r"[spr]k_(?:live|test)_[A-Za-z0-9]{10,}"
    r"|(?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AIPA|ANPA|ANVA|APKA|AROA|ASCA)"
    r"[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30,}"
    r"|github_pat_[A-Za-z0-9_]{22,}"
    r"|xox[bpar]-[A-Za-z0-9-]{10,}"
    r"|AIza[A-Za-z0-9_-]{35}"
    r"|sk-(?:(?:proj|ant)-[A-Za-z0-9_-]{16,}|[A-Za-z0-9_-]{32,})"
    r"|glpat-[A-Za-z0-9_-]{20,}"
    r"|npm_[A-Za-z0-9]{36}"
    r"|hf_[A-Za-z0-9]{30,}"
    r")"
)

_PATTERNS = LazyPatterns(
    {
        "_EMAIL_VALUE": (r"[^@\s/]+@[^@\s/]+\.[A-Za-z]{2,}", 0),
        "_TOKEN_VALUE": (r"[A-Za-z0-9_\-.~+=]{20,}", 0),
        "_CREDENTIAL_RUN": (_CREDENTIAL_RUN_SOURCE, 0),
        "_TOKEN_CLASS_BOUNDARY": (
            r"(?<=[a-z])(?=[A-Z])|(?<=[0-9])(?=[A-Za-z])|(?<=[A-Za-z])(?=[0-9])",
            0,
        ),
    }
)
__getattr__ = module_attribute_lookup(_PATTERNS)


_MIN_TOKEN_CLASS_BOUNDARIES = 4


def value_is_email_or_secret_token(value: str) -> bool:
    """An email address, or a long run of letters and digits that changes class
    (lower to upper, letter to digit) the way a random token does and a word,
    slug or file name does not."""
    if _PATTERNS["_EMAIL_VALUE"].fullmatch(value):
        return True
    return (
        _PATTERNS["_TOKEN_VALUE"].fullmatch(value) is not None
        and len(_PATTERNS["_TOKEN_CLASS_BOUNDARY"].findall(value))
        >= _MIN_TOKEN_CLASS_BOUNDARIES
    )


_REQUOTE_SAFE = "[]/=&;:,@+"


def contains_credential_run(text: str) -> bool:
    return _PATTERNS["_CREDENTIAL_RUN"].search(text) is not None


def mask_credential_runs(text: str) -> str:
    """Each well-known credential shape inside ``text`` (also percent-encoded)
    becomes ``[REDACTED]``; the text around it stays."""
    if "%" not in text:
        return _PATTERNS["_CREDENTIAL_RUN"].sub("[REDACTED]", text)
    decoded = _bounded_percent_decode(text, unquote)
    masked = _PATTERNS["_CREDENTIAL_RUN"].sub("[REDACTED]", decoded)
    return text if masked == decoded else quote(masked, safe=_REQUOTE_SAFE)


def mask_name_shapes(name: str) -> str:
    """A request-derived name as it may be written into a reason: a name that
    is an email address or a random token is hidden whole, a credential inside
    it is masked. Never ``name_is_sensitive``: that decides about a name's
    VALUE, and the carrier's name (``password``, ``Authorization``) stays named."""
    if value_is_email_or_secret_token(name):
        return "[REDACTED]"
    return mask_credential_runs(name)
