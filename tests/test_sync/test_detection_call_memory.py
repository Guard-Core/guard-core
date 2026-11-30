import random
import re
import tracemalloc
from email.message import Message
from email.parser import Parser
from email.policy import compat32
from io import StringIO
from urllib.parse import parse_qsl, quote_from_bytes

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import form_pairs
from guard_core.sync._utils.body_form_scan import (
    _HeaderThenBody,
    _multipart_leaf_parts,
    _TextHeadersPolicy,
)
from guard_core.sync._utils.form_pairs import iter_form_pairs
from guard_core.sync.detection_engine import binary_islands, preprocessor
from guard_core.sync.detection_engine.binary_islands import (
    _ISLAND_RUN_RE,
    extract_binary_islands,
)
from guard_core.sync.detection_engine.binary_prefix import (
    _BINARY_ARTIFACT_RE,
    _BINARY_DENSITY_LIMIT,
    _BINARY_DENSITY_RADIUS,
    build_binary_prefix,
    match_is_binary_dense,
)
from guard_core.sync.detection_engine.preprocessor import collapse_whitespace_runs
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sus_patterns.test_detection_benchmark import (
    BENIGN_CORPUS,
    MALICIOUS_CORPUS,
)
from tests.test_sync.conftest import SyncMockGuardRequest

_GENERATED_CASES = 20000
_ONE_MIB = 1048576
_BODY_MEMORY_FACTOR = 8
_MULTIPART_BODY_MEMORY_FACTOR = 14
_WORDS = (
    b"quarterly onboarding metrics for the regional sales team include revenue "
    b"churn retention pipeline coverage forecast accuracy and headcount plans "
)
_WINDOWS = [1, 2, 3, 7, 13]


def _reference_binary_prefix(content: str) -> list[int]:
    # The per-character list exactly as in e79132b6 (landing-6d), kept only here.
    prefix = [0] * (len(content) + 1)
    count = 0
    filled = 0
    for match in _BINARY_ARTIFACT_RE.finditer(content):
        count += 1
        boundary = match.end()
        prefix[filled + 1 : boundary] = [count - 1] * (boundary - filled - 1)
        prefix[boundary] = count
        filled = boundary
    prefix[filled:] = [count] * (len(content) + 1 - filled)
    return prefix


def _reference_match_is_binary_dense(
    binary_prefix: list[int] | None, match: re.Match[str]
) -> bool:
    if binary_prefix is None:
        return False
    high = min(match.end() + _BINARY_DENSITY_RADIUS, len(binary_prefix) - 1)
    low = max(match.start() - _BINARY_DENSITY_RADIUS, 0)
    return binary_prefix[high] - binary_prefix[low] >= _BINARY_DENSITY_LIMIT


def _corpus_payloads() -> list[str]:
    payloads = [case.payload for case in MALICIOUS_CORPUS]
    payloads += [case.payload for case in BENIGN_CORPUS]
    return payloads + [
        quote_from_bytes(p.encode("utf-8", "surrogateescape")) for p in payloads
    ]


def _generated(alphabet: str, lengths: list[int], seed: int) -> list[str]:
    rng = random.Random(seed)
    return [
        "".join(rng.choice(alphabet) for _ in range(rng.choice(lengths)))
        for _ in range(_GENERATED_CASES)
    ]


_BINARY_ALPHABET = "abc ' --\x00\x01\x80\xa0ƀ�\udc80\x7f\n é"
_WHITESPACE_ALPHABET = "ab \t\r\n\x0b\x0c\x1c\x1f\x85\xa0  ​　"
_FORM_ALPHABET = "ab%+&=89AFc0 \x80é\udc80%C3%A9%80%E2%82%AC%41"

_BINARY_INPUTS = _corpus_payloads() + _generated(
    _BINARY_ALPHABET, [0, 1, 5, 60, 200, 400], 20261025
)
_WHITESPACE_INPUTS = _corpus_payloads() + _generated(
    _WHITESPACE_ALPHABET, [0, 1, 5, 60, 200], 20261026
)
_FORM_INPUTS = _corpus_payloads() + _generated(
    _FORM_ALPHABET, [0, 1, 6, 60, 200], 20261027
)


def test_binary_prefix_counts_equal_the_e79132b6_list_at_every_index() -> None:
    probe = re.compile(r"[a-c']|\S+")
    for content in _BINARY_INPUTS:
        reference = _reference_binary_prefix(content)
        compact = build_binary_prefix(content)
        assert compact.length == len(reference) - 1
        assert [compact.count_before(i) for i in range(len(reference))] == reference
        for match in probe.finditer(content):
            assert match_is_binary_dense(compact, match) == (
                _reference_match_is_binary_dense(reference, match)
            ), repr(content)


def test_binary_prefix_generated_inputs_include_dense_and_clean_neighborhoods() -> None:
    probe = re.compile(r"'")
    verdicts = {
        match_is_binary_dense(build_binary_prefix(content), match)
        for content in _BINARY_INPUTS
        for match in probe.finditer(content)
    }
    assert verdicts == {True, False}
    first = re.match("a", "a")
    assert first is not None
    assert match_is_binary_dense(None, first) is False


@pytest.mark.parametrize("window", [*_WINDOWS, None])
def test_collapse_whitespace_runs_equals_re_sub_at_any_window(
    window: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if window is not None:
        monkeypatch.setattr(preprocessor, "_COLLAPSE_WINDOW", window)
    for content in _WHITESPACE_INPUTS:
        assert collapse_whitespace_runs(content) == re.sub(r"\s+", " ", content), repr(
            content
        )


@pytest.mark.parametrize("window", [*_WINDOWS, None])
def test_iter_form_pairs_equals_parse_qsl_at_any_window(
    window: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if window is not None:
        monkeypatch.setattr(form_pairs, "PERCENT_DECODE_WINDOW", window)
    for content in _FORM_INPUTS:
        assert list(iter_form_pairs(content)) == parse_qsl(
            content, keep_blank_values=True, errors="surrogateescape"
        ), repr(content)


def test_inputs_longer_than_the_windows_keep_the_stdlib_and_re_output() -> None:
    rng = random.Random(7)
    pieces = [
        "ab",
        "%41",
        "%C3",
        "%A9",
        "%E2%82%AC",
        "+",
        "&",
        "=",
        "  ",
        "\n",
        "%",
        "é",
    ]
    for _ in range(6):
        content = "".join(rng.choice(pieces) for _ in range(40000))
        assert list(iter_form_pairs(content)) == parse_qsl(
            content, keep_blank_values=True, errors="surrogateescape"
        )
        assert collapse_whitespace_runs(content) == re.sub(r"\s+", " ", content)
        reference = _reference_binary_prefix(content)
        compact = build_binary_prefix(content)
        assert [compact.count_before(i) for i in range(0, len(reference), 97)] == (
            reference[::97]
        )


_MULTIPART_TOKENS = [
    "--B",
    "--B--",
    "--B\r\n",
    "\r\n",
    "\n",
    "\r",
    'Content-Disposition: form-data; name="a"',
    'Content-Disposition: form-data; name="f"; filename="x.bin"',
    "Content-Type: text/plain",
    "Content-Type: multipart/mixed; boundary=C",
    "--C",
    "--C--",
    "Content-Transfer-Encoding: base64",
    "X-Folded: a\r\n b",
    ": ",
    "abc def",
    "\x80\x81",
    "é",
    "\udc80",
    "\x00",
    "1 OR 1=1",
]
_MULTIPART_TYPE = "multipart/form-data; boundary=B"
_MULTIPART_HEADER = f"Content-Type: {_MULTIPART_TYPE}\r\nMIME-Version: 1.0\r\n\r\n"


def _generated_multipart_bodies(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    bodies = [
        "".join(
            rng.choice(_MULTIPART_TOKENS) for _ in range(rng.choice([0, 3, 12, 40]))
        )
        for _ in range(count)
    ]
    filler = "".join(
        rng.choice(["x", "\n", "\r\n", "é", "\udc80"]) for _ in range(9000)
    )
    for edge in (8191, 8192, 8193, 16383, 16384, 16385):
        for tail in ("\r\n--B--\r\n", "\n--B--", ""):
            bodies.append(
                '--B\r\nContent-Disposition: form-data; name="f"; filename="x"'
                "\r\n\r\n" + (filler * 2)[:edge] + tail
            )
    return bodies


def test_header_then_body_reader_returns_the_stringio_chunks() -> None:
    rng = random.Random(20261028)
    for body in _generated_multipart_bodies(300, 20261028):
        for size in (1, 7, 8192, rng.randint(1, 500)):
            reference = StringIO(_MULTIPART_HEADER + body)
            reader = _HeaderThenBody(_MULTIPART_HEADER, body)
            while True:
                expected = reference.read(size)
                assert reader.read(size) == expected
                if not expected:
                    break


def _reference_leaf_shape(body: str) -> object:
    # The joined-string parsestr form as in 7edb5c8d (landing-6d), kept only here.
    # compat32 stays the reference wherever it reads a header as text; only a body
    # with surrogate-escaped bytes, where compat32 returns a Header, uses the policy.
    has_surrogates = any("\udc80" <= char <= "\udcff" for char in body)
    policy = _TextHeadersPolicy() if has_surrogates else compat32
    try:
        message = Parser(policy=policy).parsestr(_MULTIPART_HEADER + body)
        if not message.is_multipart():
            return None
        return _message_shape_of([p for p in message.walk() if not p.is_multipart()])
    except UnicodeError as error:
        return type(error)


def _chunked_leaf_shape(body: str) -> object:
    try:
        leaves = _multipart_leaf_parts(body, _MULTIPART_TYPE)
        return None if leaves is None else _message_shape_of(leaves)
    except UnicodeError as error:
        return type(error)


def test_header_then_body_reader_without_a_size_returns_the_rest() -> None:
    reader = _HeaderThenBody("head\r\n", "body")
    assert reader.read(2) == "he"
    assert reader.read() == "ad\r\nbody"
    assert reader.read(8192) == ""


def test_multipart_parse_without_the_joined_copy_equals_parsestr() -> None:
    inputs = _corpus_payloads() + _generated_multipart_bodies(
        _GENERATED_CASES, 20261029
    )
    shapes = [_reference_leaf_shape(body) for body in inputs]
    for body, shape in zip(inputs, shapes, strict=True):
        assert _chunked_leaf_shape(body) == shape, repr(body)
    assert any(isinstance(shape, list) and shape for shape in shapes)
    assert any(shape is None for shape in shapes)


def _message_shape_of(parts: list[Message]) -> list[tuple[object, ...]]:
    return [
        (
            part.get_content_type(),
            [(name, str(value)) for name, value in part.items()],
            getattr(part, "_payload", None),
            [type(defect) for defect in part.defects],
        )
        for part in parts
    ]


def _reference_extract_binary_islands(content: str, min_run_length: int) -> list[str]:
    # The findall form exactly as in 7edb5c8d (landing-6d), kept only here.
    if min_run_length <= 1:
        return [content]
    return [
        run for run in _ISLAND_RUN_RE.findall(content) if len(run) >= min_run_length
    ]


@pytest.mark.parametrize("window", [*_WINDOWS, None])
def test_extract_binary_islands_equals_the_findall_form(
    window: int | None, monkeypatch: pytest.MonkeyPatch
) -> None:
    if window is not None:
        monkeypatch.setattr(binary_islands, "_ISLAND_WINDOW", window)
    inputs = _BINARY_INPUTS + _generated(
        "ab \t\n\x00\x80\udc80é\U0001f600\ufffd", [0, 1, 9, 80, 300], 20261030
    )
    for content in inputs:
        for minimum in (0, 1, 2, 4, 8, 16):
            assert extract_binary_islands(content, minimum) == (
                _reference_extract_binary_islands(content, minimum)
            ), repr(content)


def _one_mib_request(shape: str) -> SyncMockGuardRequest:
    if shape == "flat":
        body = (_WORDS * (_ONE_MIB // len(_WORDS) + 1))[:_ONE_MIB]
        content_type = "text/plain"
    elif shape == "multipart-binary":
        boundary = "wp99boundary"
        head = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
            f'filename="blob.bin"\r\nContent-Type: application/octet-stream\r\n\r\n'
        ).encode()
        tail = f"\r\n--{boundary}--\r\n".encode()
        blob = random.Random(99).randbytes(_ONE_MIB - len(head) - len(tail))
        body = head + blob + tail
        content_type = f"multipart/form-data; boundary={boundary}"
    else:
        raw = (_WORDS * (_ONE_MIB // (3 * len(_WORDS)) + 1))[: _ONE_MIB // 3]
        encoded = ("note=" + quote_from_bytes(raw, safe="")).encode()
        body = encoded[:_ONE_MIB].ljust(_ONE_MIB, b"a")
        content_type = "application/x-www-form-urlencoded"
    return SyncMockGuardRequest(
        method="POST",
        path="/x",
        headers={"content-type": content_type, "content-length": str(len(body))},
        body_content=body,
    )


@pytest.mark.parametrize("shape", ["flat", "escaped", "multipart-binary"])
def test_one_mib_detection_call_peak_stays_a_small_multiple_of_the_body(
    shape: str,
) -> None:
    config = SyncSecurityConfig(
        enable_redis=False,
        rate_limit=1000,
        detection_max_body_inspect_bytes=_ONE_MIB * 2,
    )
    detect_penetration_attempt(_one_mib_request("flat"), config)
    request = _one_mib_request(shape)
    tracemalloc.start()
    try:
        result = detect_penetration_attempt(request, config)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert not result.is_threat
    factor = (
        _MULTIPART_BODY_MEMORY_FACTOR
        if shape == "multipart-binary"
        else _BODY_MEMORY_FACTOR
    )
    assert peak <= factor * _ONE_MIB
