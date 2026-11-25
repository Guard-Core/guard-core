"""Path-segment classifier for traversal toward a secret or a certificate.

The row only finds a name. The verdict walks the run of path characters that ends at
the name once, forward, remembering the last ``../`` step (``../``, ``..\\``,
``..%2f``, ``..%5c``, with ``;`` path parameters ignored), so a new directory or file
name is one entry in a list and no verdict depends on how many characters or
directories sit between the step and the file: a secret-named file is flagged at any
depth and any distance, and a ``.crt`` or ``.cer`` file is flagged only beside a
secret-named directory (a public certificate link stays clean).
"""

import re
import threading
from functools import lru_cache
from urllib.parse import unquote

# A run of path characters, ``;`` and ``=`` included so a path parameter
# (``..;/``, ``/;jsessionid=1/``) never ends it.
_BACKWARD_RUN_RE = re.compile(r"[\w.%\\/;=-]*")
_FORWARD_RUN_RE = re.compile(r"[\w.%\\/;=-]+")
_NOT_PATH_CHAR_RE = re.compile(r"[^\w.%\\/;=-]")
# A step is two dots and a separator; the walk's separators, the encoded backslash
# step row and _split_path's replacements all read this one list.
_STEPS = ("../", "..\\", "..%2f", "..%5c")
_STEP_DOTS = ".."
_STEP_SEPARATORS = tuple(step[len(_STEP_DOTS) :] for step in _STEPS)
_SEPARATOR_RE = re.compile(
    "|".join(re.escape(separator) for separator in _STEP_SEPARATORS),
    re.IGNORECASE,
)
_ENCODED_STEP_SEPARATORS = tuple(
    separator for separator in _STEP_SEPARATORS if separator.startswith("%")
)
# An encoded step is a backslash step unless its separator decodes to a slash.
ENCODED_BACKSLASH_STEP_FINDER_RE = "|".join(
    re.escape(_STEP_DOTS + separator)
    for separator in _ENCODED_STEP_SEPARATORS
    if unquote(separator) != "/"
)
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
    folded = path.lower()
    for separator in _ENCODED_STEP_SEPARATORS:
        folded = folded.replace(separator.lower(), "/")
    segments = folded.replace("\\", "/").split("/")
    return [segment.partition(";")[0] for segment in segments]


class _PathWalk:
    """One forward pass over the run of path characters that holds a candidate.

    The pass remembers whether a ``../`` step has gone by and whether a secret-named
    directory came after the last one, so a candidate costs the text between it and
    the previous candidate and no verdict depends on how far back the step lies: the
    first candidate of a run finds the run's start once, with one backward match, and
    every later candidate of the run continues from where the last one stopped."""

    __slots__ = ("text", "scanned_to", "segment_start", "has_step", "in_secret_dir")

    def __init__(self, text: str, start: int) -> None:
        self.text = text
        self.scanned_to = self.segment_start = start
        self.has_step = self.in_secret_dir = False

    def advance_to(self, position: int) -> None:
        for separator in _SEPARATOR_RE.finditer(self.text, self.scanned_to, position):
            segment = self.text[self.segment_start : separator.start()]
            segment = segment.lower().partition(";")[0]
            if segment.endswith(_STEP_DOTS):
                self.has_step, self.in_secret_dir = True, False
            elif segment in _SECRET_DIRECTORY_NAMES:
                self.in_secret_dir = True
            self.segment_start = separator.end()
        self.scanned_to = position


@lru_cache(maxsize=2)
def _reversed(text: str) -> str:
    return text[::-1]


_WALKS = threading.local()


def _walk_reaching(text: str, start: int) -> _PathWalk:
    """The walk of the run that holds ``start``, advanced to ``start``."""
    walk = getattr(_WALKS, "walk", None)
    if (
        walk is None
        or walk.text is not text
        or walk.scanned_to > start
        or _NOT_PATH_CHAR_RE.search(text, walk.scanned_to, start)
    ):
        run = _BACKWARD_RUN_RE.match(_reversed(text), len(text) - start)
        walk = _WALKS.walk = _PathWalk(
            text, start - (run.end() - run.start() if run else 0)
        )
    walk.advance_to(start)
    return walk


def _path_is_sensitive(segments: list[str]) -> bool:
    *directories, name = segments or [""]
    candidates = _names_without_one_trailing_suffix(name)
    if any(map(_is_secret_file, candidates)):
        return True
    return bool(_SECRET_DIRECTORY_NAMES.intersection(directories)) and any(
        candidate.endswith(_CERTIFICATE_SUFFIXES) for candidate in candidates
    )


def path_steps_toward_a_certificate(path: str) -> bool:
    """A ``../`` step toward a ``.crt`` or ``.cer`` name: D-349 decides it (flagged
    only beside a secret-named directory), not the script-extension row."""
    *directories, name = _split_path(path.partition("?")[0])
    return ".." in directories and name.endswith(_CERTIFICATE_SUFFIXES)


def secret_path_candidate_is_sensitive(match: re.Match[str]) -> bool:
    walk = _walk_reaching(match.string, match.start())
    name = match.string[walk.segment_start : match.end()].lower().partition(";")[0]
    walk.scanned_to = match.end()
    if not walk.has_step:
        return False
    candidates = _names_without_one_trailing_suffix(name)
    return any(map(_is_secret_file, candidates)) or (
        walk.in_secret_dir
        and any(c.endswith(_CERTIFICATE_SUFFIXES) for c in candidates)
    )


def encoded_backslash_step_is_sensitive(match: re.Match[str]) -> bool:
    """The path after ``..%5c`` (the processed views decode the escape into noise, so
    the raw view finds the step itself and the path is read forward from it). A step
    inside the run of an earlier step that was not sensitive is not either: its path
    is a part of the one already read, so it costs nothing."""
    text, start = match.string, match.start()
    judged = getattr(_WALKS, "judged", None)
    if judged is not None and judged[0] is text and judged[1] < start < judged[2]:
        return False
    tail = _FORWARD_RUN_RE.match(text, match.end())
    sensitive = tail is not None and _path_is_sensitive(_split_path(tail.group()))
    if not sensitive:
        _WALKS.judged = (text, start, tail.end() if tail else match.end())
    return sensitive
