import logging
import re
from collections.abc import Callable, Collection
from functools import lru_cache
from typing import Protocol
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
        "_EMAIL_DOMAIN": (r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}", 0),
        "_EMAIL_LOCAL_REVERSED": (r"[A-Za-z0-9._%+-]+", 0),
        "_URL_AUTHORITY_END": (r"[/?\s\"']", 0),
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


_EMAIL_LOCAL_MAX = 64


def _email_local_length(text: str, at: int, floor: int) -> int:
    behind = text[max(at - _EMAIL_LOCAL_MAX, floor) : at][::-1]
    run = _PATTERNS["_EMAIL_LOCAL_REVERSED"].match(behind)
    return 0 if run is None else run.end()


def mask_email_runs(text: str) -> str:
    """Each email address inside ``text`` becomes ``[REDACTED]``; the text around
    it stays. Gated on ``@`` and expanded around each one in bounded steps (64
    characters back, at most 9 labels forward), so the work is linear in the text
    length: a plain regex search from every start is quadratic on a long run."""
    at = text.find("@")
    if at < 0:
        return text
    out: list[str] = []
    kept = 0
    while at >= 0:
        domain = _PATTERNS["_EMAIL_DOMAIN"].match(text, at + 1)
        local = _email_local_length(text, at, kept) if domain is not None else 0
        if domain is None or not local:
            at = text.find("@", at + 1)
            continue
        out.extend((text[kept : at - local], "[REDACTED]"))
        kept = domain.end()
        at = text.find("@", kept)
    out.append(text[kept:])
    return "".join(out)


_URL_AUTHORITY_MAX = 512


def mask_url_userinfo(text: str) -> str:
    """``scheme://user:PASSWORD@host`` becomes ``scheme://user:[REDACTED]@host``.

    The authority runs from ``://`` to the first ``/``, ``?``, whitespace or quote
    (at most 512 characters; a ``#`` does not end it, because a password may hold
    one) and its userinfo ends at the LAST ``@`` in it, so an ``@`` inside the
    user or the password does not cut the mask short. The mask runs from the first
    ``:`` of the userinfo to that ``@``. Every step is a ``find`` or ``rfind`` over
    a bounded window, so the work is linear in the text length."""
    if "://" not in text or "@" not in text:
        return text
    out: list[str] = []
    kept = 0
    scheme_end = text.find("://")
    while scheme_end >= 0:
        start = scheme_end + 3
        window = text[start : start + _URL_AUTHORITY_MAX]
        ended = _PATTERNS["_URL_AUTHORITY_END"].search(window)
        authority = window if ended is None else window[: ended.start()]
        at = authority.rfind("@")
        colon = authority.find(":")
        if 0 <= colon < at:
            out.extend((text[kept : start + colon + 1], "[REDACTED]"))
            kept = start + at
        scheme_end = text.find("://", start + len(authority))
    out.append(text[kept:])
    return "".join(out)


def _masked_through_decoding(text: str, mask: Callable[[str], str]) -> str:
    if "%" not in text:
        return mask(text)
    decoded = _bounded_percent_decode(text, unquote)
    masked = mask(decoded)
    return (
        text
        if masked == decoded
        else quote(masked, safe=_REQUOTE_SAFE, errors="surrogatepass")
    )


def _credential_runs(text: str) -> str:
    return str(_PATTERNS["_CREDENTIAL_RUN"].sub("[REDACTED]", text))


def mask_credential_runs(text: str) -> str:
    """Each well-known credential shape inside ``text`` (also percent-encoded)
    becomes ``[REDACTED]``; the text around it stays."""
    return _masked_through_decoding(text, _credential_runs)


def _text_shapes(text: str) -> str:
    return mask_email_runs(mask_url_userinfo(_credential_runs(text)))


def mask_text_shapes(text: str) -> str:
    """Credential runs, the password of a URL's userinfo and email addresses,
    also percent-encoded: what every shown text passes through."""
    return _masked_through_decoding(text, _text_shapes)


def mask_name_shapes(name: str) -> str:
    """A request-derived name as it may be written into a reason or a log line:
    a credential run or an email address inside it is masked and the rest stays.
    Never ``name_is_sensitive``: that decides about a name's VALUE, and the
    carrier's name (``password``, ``Authorization``) stays named. Accepted limit:
    a random token with no known prefix, used as a name, is shown."""
    return mask_email_runs(mask_credential_runs(name))


class SensitiveLogNames(Protocol):
    @property
    def log_sensitive_params(self) -> frozenset[str]: ...

    @property
    def log_sensitive_body_fields(self) -> frozenset[str]: ...

    @property
    def log_sensitive_headers(self) -> frozenset[str]: ...


def redacted_exception_text(
    error: object, config: SensitiveLogNames | None = None
) -> str:
    """The text of ``error`` as it may be written into a log line, an event reason
    or a message that is logged later: credential runs, the password of a URL's
    userinfo, email addresses and the value of a sensitive-named pair are masked,
    with the config's sensitive names when the site has a config and the defaults
    otherwise. The exception object itself (``exc_info``) is not touched. The
    import is local because request_logging imports half of the engine. An
    exception whose ``str()`` raises is named by its type: the log call that
    reports an error never replaces it with another one."""
    from guard_core.sync._utils.request_logging import redact_blob_for_display

    try:
        text = str(error)
    except Exception:
        return f"<{type(error).__name__}: unprintable>"
    if config is None:
        return redact_blob_for_display(text, None, None)
    return redact_blob_for_display(
        text,
        config.log_sensitive_params,
        config.log_sensitive_body_fields,
        config.log_sensitive_headers,
    )


class _MaskExceptionTextOfRecord(logging.Filter):
    """Masks credential, email and URL-password shapes in the traceback text of a
    record (``record.exc_text``, which every formatter that does not format the
    exception itself prints). The frames stay and so does ``exc_info``."""

    _TRACEBACK = logging.Formatter()

    def filter(self, record: logging.LogRecord) -> bool:
        info = record.exc_info
        if info is not None and info[1] is not None:
            text = record.exc_text or self._TRACEBACK.formatException(info)
            record.exc_text = mask_text_shapes(text)
        return True


_MASK_EXCEPTION_TEXT = _MaskExceptionTextOfRecord()


def masking_tracebacks(logger: logging.Logger) -> logging.Logger:
    """``logger`` with the traceback masking filter on it. A filter of a parent
    logger does not see the records of its children, so every logger the engine
    writes to goes through here."""
    logger.addFilter(_MASK_EXCEPTION_TEXT)
    return logger
