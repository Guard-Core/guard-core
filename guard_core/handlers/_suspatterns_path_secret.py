"""Path-segment classifier for traversal toward a secret or a certificate.

The row only finds a ``../`` step. The verdict reads the path that follows (one run of
path characters, at most ``_MAX_PATH_TAIL`` of them) as segments, so a new directory or
file name is one entry in a list and no verdict depends on how many directories sit
between the step and the file: a secret-named file within five segments is flagged as
v4.4.0 flags it, and a ``.crt`` or ``.cer`` file is flagged only beside a
secret-named directory (a public certificate link stays clean).
"""

import re

_MAX_PATH_TAIL = 256
_PATH_TAIL_RE = re.compile(r"[\w.\\/-]+")
_MAX_SECRET_FILE_SEGMENTS = 5
_MAX_SEGMENT_CHARS = 64
_SECRET_FILE_NAMES = frozenset(
    {
        "secret",
        "secrets",
        "credential",
        "credentials",
        "password",
        "passwords",
        "shadow",
        ".env",
        ".htpasswd",
        ".netrc",
        ".pgpass",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
_SECRET_FILE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
_CERTIFICATE_SUFFIXES = (".crt", ".cer")
_SECRET_DIRECTORY_NAMES = frozenset(
    {
        "private",
        "secret",
        "secrets",
        "key",
        "keys",
        "credential",
        "credentials",
        "keystore",
        "backup",
        "backups",
    }
)
_TRAILING_SUFFIXES = frozenset(
    {
        "yml",
        "yaml",
        "json",
        "txt",
        "ini",
        "conf",
        "cfg",
        "toml",
        "xml",
        "properties",
        "bak",
        "env",
    }
)


# The finder is built from the lists above, so a new name is one entry. It finds the
# name; the verdict looks back for the nearest "../" inside the window. A body without
# any of the names never reaches the validator (required literals).
SECRET_PATH_FINDER_RE = (
    r"(?:"
    + "|".join(
        map(
            re.escape,
            sorted(
                _SECRET_FILE_NAMES
                | set(_SECRET_FILE_SUFFIXES)
                | set(_CERTIFICATE_SUFFIXES)
            ),
        )
    )
    + r")"
)


def _names_without_one_trailing_suffix(name: str) -> tuple[str, ...]:
    base, _, suffix = name.rpartition(".")
    if base and suffix in _TRAILING_SUFFIXES:
        return name, base
    return (name,)


def _is_secret_file(name: str) -> bool:
    return name in _SECRET_FILE_NAMES or (
        name.endswith(_SECRET_FILE_SUFFIXES) and len(name) > len(".pem")
    )


def _segments_of_the_path_before(match: re.Match[str]) -> list[str]:
    """The segments of the path that starts at the nearest ``../`` or ``..\\`` before
    the name, and runs on through it; empty when no step lies within the window."""
    text = match.string
    end = match.end()
    window_start = max(0, match.start() - _MAX_PATH_TAIL)
    step = max(
        text.rfind("../", window_start, match.start()),
        text.rfind("..\\", window_start, match.start()),
    )
    if step < 0:
        return []
    tail = _PATH_TAIL_RE.match(text, step + 3, end + _MAX_PATH_TAIL)
    return tail.group().lower().replace("\\", "/").split("/") if tail else []


def _within_the_secret_file_limits(segments: list[str]) -> bool:
    return len(segments) <= _MAX_SECRET_FILE_SEGMENTS and all(
        len(segment) <= _MAX_SEGMENT_CHARS for segment in segments
    )


def secret_path_candidate_is_sensitive(match: re.Match[str]) -> bool:
    *directories, name = _segments_of_the_path_before(match) or [""]
    candidates = _names_without_one_trailing_suffix(name)
    if any(map(_is_secret_file, candidates)):
        return _within_the_secret_file_limits([*directories, name])
    return bool(_SECRET_DIRECTORY_NAMES.intersection(directories)) and any(
        candidate.endswith(_CERTIFICATE_SUFFIXES) for candidate in candidates
    )
