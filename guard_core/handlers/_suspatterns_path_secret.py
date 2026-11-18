"""Path-segment classifier for traversal toward a secret or a certificate.

The row only finds a ``../`` step. The verdict reads the path that follows (one run of
path characters, at most ``_MAX_PATH_TAIL`` of them) as segments, so a new directory or
file name is one entry in a list and no verdict depends on how many directories sit
between the step and the file: a secret-named file is flagged at any depth inside the
window, and a ``.crt`` or ``.cer`` file is flagged only beside a secret-named
directory (a public certificate link stays clean). The step is ``../``, ``..\\`` or
the encoded ``..%2f`` and ``..%5c``.
"""

import re

_MAX_PATH_TAIL = 1024
_PATH_TAIL_RE = re.compile(r"[\w.%\\/-]+")
ENCODED_BACKSLASH_STEP_FINDER_RE = r"\.\.%5c"
_STEPS = ("../", "..\\", "..%2f", "..%5c")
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
    + r")(?:\.(?:"
    + "|".join(sorted(_TRAILING_SUFFIXES))
    + r"))?(?![\w.%\\/-])"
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


def _split_path(path: str) -> list[str]:
    folded = path.lower().replace("%5c", "/").replace("%2f", "/")
    return folded.replace("\\", "/").split("/")


def _segments_of_the_path_before(match: re.Match[str]) -> list[str]:
    """The segments of the path that starts at the nearest step before the name and
    runs on through it; empty when no step lies within the window."""
    end = match.end()
    window_start = max(0, match.start() - _MAX_PATH_TAIL)
    folded = match.string[window_start:end].lower()
    found = [
        (folded.rfind(step, 0, match.start() - window_start), step) for step in _STEPS
    ]
    step_start, step = max(found)
    if step_start < 0:
        return []
    tail = _PATH_TAIL_RE.match(
        match.string, window_start + step_start + len(step), end + _MAX_PATH_TAIL
    )
    if tail is None:
        return []
    return (
        tail.group()
        .lower()
        .replace("%5c", "/")
        .replace("%2f", "/")
        .replace("\\", "/")
        .split("/")
    )


def _path_is_sensitive(segments: list[str]) -> bool:
    *directories, name = segments or [""]
    candidates = _names_without_one_trailing_suffix(name)
    if any(map(_is_secret_file, candidates)):
        return True
    return bool(_SECRET_DIRECTORY_NAMES.intersection(directories)) and any(
        candidate.endswith(_CERTIFICATE_SUFFIXES) for candidate in candidates
    )


def secret_path_candidate_is_sensitive(match: re.Match[str]) -> bool:
    return _path_is_sensitive(_segments_of_the_path_before(match))


def encoded_backslash_step_is_sensitive(match: re.Match[str]) -> bool:
    """The path after ``..%5c`` (the processed views decode the escape into noise, so
    the raw view finds the step itself and the path is read forward from it)."""
    end = match.end()
    tail = _PATH_TAIL_RE.match(match.string, end, end + _MAX_PATH_TAIL)
    return tail is not None and _path_is_sensitive(_split_path(tail.group()))
