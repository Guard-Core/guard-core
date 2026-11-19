"""The secret path classifier is one forward pass with no look-back window: a name
padded away from its ``../`` is still found, ``;`` path parameters do not hide it,
and the work stays linear however many candidates share a run."""

import re
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from types import FrameType

import pytest

from guard_core.handlers import _suspatterns_path_secret as path_secret
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header")

_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


async def _letters(manager: SusPatternsManager, text: str) -> str:
    out = []
    for context in CONTEXTS:
        result = await manager.detect(
            content=text, ip_address="203.0.113.9", context=context
        )
        out.append("T" if result["is_threat"] else "-")
    return "".join(out)


@pytest.mark.parametrize("pad", [1, 1020, 1021, 1024, 100_000])
@pytest.mark.parametrize(
    "shape",
    [
        "../{pad}/id_rsa",
        "../private/{pad}/x.crt",
        "..%2f{pad}%2fid_rsa",
        "..%5c{pad}%5cid_rsa",
        "../{pad}\\id_rsa",
    ],
)
async def test_the_verdict_does_not_depend_on_the_padding(
    default_manager: SusPatternsManager, shape: str, pad: int
) -> None:
    padded = shape.format(pad="a" * pad)
    baseline = shape.format(pad="a" * 1000)
    got = await _letters(default_manager, padded)
    assert got[:2] == "TT", (shape, pad, got)
    assert got[:3] == (await _letters(default_manager, baseline))[:3], (shape, pad)


@pytest.mark.parametrize(
    "text",
    [
        "../;/..;/private/;/a/;/s.crt",
        "../a;x=1/id_rsa",
        "../private;x=1/s.crt",
        "..;/../id_rsa",
        "../a%2f;/b%5c;jsessionid=1/id_rsa",
        "../a/..%2fprivate%5c;/s.crt",
        "x..%2f..%2fid_rsa",
        "xxxxxxxxxx../id_rsa",
    ],
)
async def test_a_path_parameter_does_not_hide_the_name(
    default_manager: SusPatternsManager, text: str
) -> None:
    assert (await _letters(default_manager, text))[:2] == "TT"


@pytest.mark.parametrize(
    "text",
    [
        "../keyboard.pem.html",
        "../secret-santa.html",
        "../private-note.txt",
        "../keys.html",
        "../certs/ca.crt",
        "../mysecret",
        "../not_id_rsa",
        "../secretary/a.crt",
        "../backups2/a.crt",
        "../my-private/a.crt",
        "../private.d/a.crt",
        "a/id_rsa",
        "../;/certs/;/ca.crt",
    ],
)
async def test_the_benign_list_stays_clean(
    default_manager: SusPatternsManager, text: str
) -> None:
    letters = await _letters(default_manager, text)
    assert letters[:2] == "--", (text, letters)


def _validator_opcodes(body: str) -> int:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    matches = list(finder.finditer(body))
    ops = [0]

    def tracer(frame: FrameType, event: str, arg: object) -> "_Tracer | None":
        frame.f_trace_opcodes = True
        if event == "opcode":
            ops[0] += 1
        return tracer

    sys.settrace(tracer)
    try:
        for found in matches:
            path_secret.secret_path_candidate_is_sensitive(found)
    finally:
        sys.settrace(None)
    return ops[0]


@pytest.mark.parametrize(
    "unit",
    ["id_rsa;", "../a/id_rsa ", "x.crt;", "../private/s.crt;", "a;secret;", "../a/"],
)
def test_the_work_grows_at_most_linearly(unit: str) -> None:
    small = _validator_opcodes("../" + unit * 2000)
    large = _validator_opcodes("../" + unit * 8000)
    assert large <= 4.4 * small, (unit, small, large)


def test_a_step_inside_a_run_that_was_not_sensitive_is_skipped() -> None:
    forward = re.compile(path_secret.ENCODED_BACKSLASH_STEP_FINDER_RE, re.IGNORECASE)
    found = list(forward.finditer("..%5ca" * 2000))
    verdicts = [path_secret.encoded_backslash_step_is_sensitive(m) for m in found]
    assert not any(verdicts)
    again = [path_secret.encoded_backslash_step_is_sensitive(m) for m in found]
    assert not any(again)
    secret = "..%5ca" * 3 + "%5cid_rsa"
    assert any(
        path_secret.encoded_backslash_step_is_sensitive(m)
        for m in forward.finditer(secret)
    )


# Round 4 pin (6.1260): the encoded backslash row, _split_path's replacements and
# the walk's separator row all read _STEPS, so one new step is one entry everywhere.
def test_a_new_step_changes_the_finder_row_and_the_split() -> None:
    source = Path(path_secret.__file__).read_text()
    line = '_STEPS = ("../", "..\\\\", "..%2f", "..%5c")'
    assert line in source
    grown = source.replace(line, line[:-1] + ', "..%255c")')
    namespace: dict = {"__name__": "path_secret_steps"}
    exec(compile(grown, path_secret.__file__, "exec"), namespace)
    assert namespace["ENCODED_BACKSLASH_STEP_FINDER_RE"] == r"\.\.%5c|\.\.%255c"
    assert namespace["_split_path"]("a%255cb") == ["a", "b"]
    assert namespace["_split_path"]("a%5cb") == ["a", "b"]
    assert path_secret.ENCODED_BACKSLASH_STEP_FINDER_RE == r"\.\.%5c"
