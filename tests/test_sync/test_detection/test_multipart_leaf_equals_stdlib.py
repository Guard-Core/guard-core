from email.message import Message
from email.parser import Parser
from email.policy import compat32

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import body_form_scan
from guard_core.sync._utils.body_form_scan import (
    _multipart_leaf_parts,
    _TextHeadersPolicy,
)
from guard_core.sync.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.sync.utils import _scan_multipart_body, detect_penetration_attempt
from tests.multipart_measure_child import run_both
from tests.test_detection.random_multipart_trees import RandomMultipartTrees
from tests.test_sync.conftest import SyncMockGuardRequest

_ROOT = "B1"
_CONTENT_TYPE = f"multipart/form-data; boundary={_ROOT}"
_ATTACK = "<script>alert(1)</script>"
_CRLF_INJECTION = "ok\r\nSet-Cookie: session=evil"
_FIELD = 'Content-Disposition: form-data; name="%s"\r\n\r\n%s\r\n'


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SyncSecurityConfig())


def _declaration(boundary: str, style: str) -> str:
    return {
        "plain": f"boundary={boundary}",
        "quoted": f'boundary="{boundary}"',
        "folded": f"\r\n boundary={boundary}",
        "rfc2231": f"boundary*=us-ascii''{boundary}",
        "wrong": f"boundary=X{boundary}",
    }[style]


def _nested(declarations: int, style: str, sibling: bool, tail: str = "deep") -> str:
    # One container part per level, the innermost holding an excluded field and a leaf;
    # style "wrong" names a child boundary that no delimiter line carries.
    depth = declarations + 1
    body = (
        f"--B{depth}\r\n"
        + _FIELD % ("skipme", _ATTACK)
        + f"--B{depth}\r\n"
        + _FIELD % ("leaf", tail)
        + f"--B{depth}--\r\n"
    )
    for level in range(depth - 1, 0, -1):
        side = f"--B{level}\r\n" + _FIELD % (f"n{level}", "v") if sibling else ""
        decl = _declaration(f"B{level + 1}", style)
        body = (
            f"{side}--B{level}\r\nContent-Type: multipart/mixed; {decl}\r\n\r\n"
            f"{body}--B{level}--\r\n"
        )
    return body


def _flat(declarations: int, where: str) -> str:
    parts = ["--B1\r\n" + _FIELD % ("skipme", _ATTACK)]
    for index in range(declarations):
        parts.append(
            f'--B1\r\nContent-Disposition: form-data; name="f{index}"\r\n'
            "Content-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\nclean\r\n"
            if where == "message"
            else f"--B1\r\nContent-Type: multipart/mixed; boundary=C{index}\r\n\r\n"
            f'--C{index}\r\nContent-Disposition: form-data; name="c{index}"\r\n\r\n'
            f"v\r\n--C{index}--\r\n"
        )
    return "".join(parts) + "--B1--\r\n"


def _padded(declarations: int, tail: str) -> str:
    return _flat(declarations, "message").removesuffix("--B1--\r\n") + tail


_SHAPES = {
    "preamble_and_epilogue": lambda n: "pre\r\n" + _padded(n, "--B1--\r\nepi\r\n"),
    "close_before_open": lambda n: "--B1--\r\n" + _padded(n, "--B1--\r\n"),
    "no_close": lambda n: _padded(n, ""),
    "no_final_eol": lambda n: _padded(
        n, "--B1\r\nContent-Type: x\r\n\r\nabc\r\n--B1--"
    ),
    "empty_parts": lambda n: _padded(n, "--B1\r\n--B1\r\n\r\n--B1\r\n\r\n\r\n--B1--"),
    "boundary_whitespace": lambda n: _padded(n, "--B1 \t\r\n\r\nyy\r\n--B1--  \r\n"),
    "container_without_boundary": lambda n: _padded(
        n, "--B1\r\nContent-Type: multipart/mixed\r\n\r\ntext\r\n--B1--\r\n"
    ),
    "container_with_wrong_child_boundary": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: multipart/mixed; boundary=Q\r\n\r\n"
        "--R\r\n\r\nleaf\r\n--R--\r\n\r\n--B1--\r\n",
    ),
    "container_leaf_ending_in_blank_line": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: multipart/mixed; boundary=Q\r\n\r\n"
        "--Q\r\n\r\nleaf\r\n--Q--\r\n\r\n--B1--\r\n",
    ),
    "unclosed_inner_container": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: multipart/mixed; boundary=Q\r\n\r\n"
        "--Q\r\n\r\nxx\r\n\r\n--B1--\r\n",
    ),
    "message_holding_unclosed_container": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: message/rfc822\r\n\r\n"
        "Content-Type: multipart/mixed; boundary=M\r\n\r\n--M\r\n\r\ninner\r\n\r\n"
        "--B1--\r\n",
    ),
    "digest_with_default_message_parts": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: multipart/digest; boundary=D\r\n\r\n"
        "--D\r\n\r\nSubject: s\r\n\r\ndigest body\r\n"
        "--D\r\nContent-Type: text/plain\r\n\r\nplain\r\n--D--\r\n--B1--\r\n",
    ),
    "delivery_status_blocks": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: message/delivery-status\r\n\r\n"
        "Reporting-MTA: dns;x\r\n\r\n"
        "Final-Recipient: rfc822;y\r\nAction: failed\r\n\r\n"
        "--B1--\r\n",
    ),
    "message_type_after_a_line_that_is_no_header": lambda n: _padded(
        n,
        "--B1\r\nno colon here\r\nContent-Type: message/rfc822\r\n\r\n"
        "Subject: s\r\n\r\ninner\r\n--B1--\r\n",
    ),
    "message_type_folded_into_a_parameter": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: message/rfc822\r\n ; x=y\r\n\r\n"
        "Subject: s\r\n\r\ninner\r\n--B1--\r\n",
    ),
    "message_type_behind_an_earlier_type": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: text/plain\r\nContent-Type: message/rfc822\r\n\r\n"
        "Subject: s\r\n\r\ninner\r\n--B1--\r\n",
    ),
    "message_type_after_a_named_header_in_any_case": lambda n: _padded(
        n,
        "--B1\r\nX-A: b\r\ncontent-TYPE:\tMessage/RFC822 \r\n\r\nSubject: s\r\n\r\n"
        "inner\r\n--B1--\r\n",
    ),
    "message_type_with_a_longer_subtype": lambda n: _padded(
        n,
        "--B1\r\nContent-Type: message/rfc8222\r\n\r\n"
        "Subject: s\r\n\r\ninner\r\n--B1--\r\n",
    ),
    "non_ascii": lambda n: _padded(
        n, '--B1\r\nContent-Disposition: form-data; name="é"\r\n\r\né\x80\r\n--B1--\r\n'
    ),
}


def _line_ends(text: str, ending: str) -> str:
    return (
        text
        if ending == "crlf"
        else text.replace("\r\n", "\n" if ending == "lf" else "\r")
    )


def _shape(parts: list[Message]) -> list[tuple[object, ...]]:
    return [
        (
            part.get_content_type(),
            [(name, str(value)) for name, value in part.items()],
            getattr(part, "_payload", None),
            [type(defect).__name__ for defect in part.defects],
        )
        for part in parts
    ]


def _reference(text: str) -> list[tuple[object, ...]] | None:
    # The standard parser over the whole body, as tests/test_detection_call_memory.py
    # does: compat32 wherever it reads a header as text.
    surrogates = any("\udc80" <= char <= "\udcff" for char in text)
    policy = _TextHeadersPolicy() if surrogates else compat32
    message = Parser(policy=policy).parsestr(
        f"Content-Type: {_CONTENT_TYPE}\r\nMIME-Version: 1.0\r\n\r\n{text}"
    )
    if not message.is_multipart():
        return None
    return _shape([part for part in message.walk() if not part.is_multipart()])


def _assert_leaves_equal(text: str) -> None:
    reference = _reference(text)
    for body in (text, text.encode("utf-8", "surrogateescape")):
        leaves = _multipart_leaf_parts(body, _CONTENT_TYPE)
        assert (None if leaves is None else _shape(leaves)) == reference


# 64 declarations is the last count the standard parser reads whole; 65 is the first the
# splitter reads, so equal leaves at both prove where it switches on.
_COUNTS = [64, 65, 70, 100, 300]


@pytest.mark.parametrize("declarations", _COUNTS)
@pytest.mark.parametrize("style", ["plain", "quoted", "folded", "rfc2231", "wrong"])
@pytest.mark.parametrize("sibling", [False, True])
@pytest.mark.parametrize("ending", ["crlf", "lf", "cr"])
def test_nested_leaves_equal_the_standard_parsers(
    declarations: int, style: str, sibling: bool, ending: str
) -> None:
    _assert_leaves_equal(_line_ends(_nested(declarations, style, sibling), ending))


@pytest.mark.parametrize("declarations", _COUNTS)
@pytest.mark.parametrize("style", ["plain", "wrong"])
@pytest.mark.parametrize("closed_to", ["B1", "B2"])
@pytest.mark.parametrize("ending", ["crlf", "cr"])
def test_nested_leaves_with_missing_closes_equal_the_standard_parsers(
    declarations: int, style: str, closed_to: str, ending: str
) -> None:
    body = _nested(declarations, style, True).rsplit(f"--{closed_to}--", 1)[0]
    _assert_leaves_equal(_line_ends(body, ending))


@pytest.mark.parametrize("declarations", _COUNTS)
@pytest.mark.parametrize("shape", list(_SHAPES))
@pytest.mark.parametrize("ending", ["crlf", "lf", "cr"])
def test_part_shapes_leaves_equal_the_standard_parsers(
    declarations: int, shape: str, ending: str
) -> None:
    _assert_leaves_equal(_line_ends(_SHAPES[shape](declarations), ending))


@pytest.mark.parametrize("declarations", _COUNTS)
@pytest.mark.parametrize("where", ["message", "container"])
def test_flat_bodies_leaves_equal_the_standard_parsers(
    declarations: int, where: str
) -> None:
    _assert_leaves_equal(_flat(declarations, where))


@pytest.mark.parametrize("declarations", [800, 801])
def test_wrong_child_boundary_leaf_keeps_its_final_line_break(
    declarations: int,
) -> None:
    text = _nested(declarations, "wrong", False)
    leaves = _multipart_leaf_parts(text, _CONTENT_TYPE)
    assert leaves is not None
    reference = _reference(text)
    assert reference is not None
    payload = leaves[0].get_payload()
    assert isinstance(payload, str)
    assert payload.endswith("--B2--\r\n")
    assert len(payload) == len(str(reference[0][2]))
    assert _shape(leaves) == reference


@pytest.mark.parametrize("declarations", [5, 64, 65, 801, 5000])
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_crlf_injection_at_a_container_leafs_end_is_detected_on_every_route(
    declarations: int, form: str
) -> None:
    text = _nested(declarations, "wrong", False, _CRLF_INJECTION)
    raw: str | bytes = text if form == "str" else text.encode()
    detected, _trigger, _threats = _scan_multipart_body(
        raw, _CONTENT_TYPE, {"skipme"}, None, "127.0.0.1", "c", "WARNING"
    )
    assert detected is True


@pytest.mark.parametrize("declarations", [65, 801])
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_excluded_field_stays_excluded_beside_a_wrong_boundary_and_a_message(
    declarations: int, form: str
) -> None:
    message = "--B1\r\nContent-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\nclean\r\n"
    chain = _nested(declarations, "wrong", False, "clean").replace(_ATTACK, "harmless")
    text = (
        "--B1\r\n"
        + _FIELD % ("skipme", _ATTACK)
        + chain.removesuffix("--B1--\r\n")
        + message
        + "--B1--\r\n"
    )
    raw: str | bytes = text if form == "str" else text.encode()
    detected, _trigger, _threats = _scan_multipart_body(
        raw, _CONTENT_TYPE, {"skipme"}, None, "127.0.0.1", "c", "WARNING"
    )
    assert detected is False
    leaves = _multipart_leaf_parts(raw, _CONTENT_TYPE)
    assert leaves is not None
    assert _shape(leaves) == _reference(text)


def _status_part(blocks: list[str], ending: str) -> str:
    return (
        "--B1\r\nContent-Type: message/delivery-status\r\n\r\n"
        + "\r\n\r\n".join(blocks)
        + ending
    )


@pytest.mark.parametrize("declarations", [65, 801])
@pytest.mark.parametrize(
    "blocks",
    [["Rep"], ["A: b", "Rep"], ["A: b", "B: c", "Rep"], ["Rep", "A: b", "Q"]],
    ids=["1", "2", "3", "plain_first"],
)
@pytest.mark.parametrize(
    "ending",
    ["\r\n--B1--\r\n", "\r\n", "\r\n\r\n--B1--\r\n"],
    ids=["closed", "open", "blank"],
)
def test_a_delivery_status_last_block_that_is_no_header_equals_the_standard_leaf(
    declarations: int, blocks: list[str], ending: str
) -> None:
    _assert_leaves_equal(_padded(declarations, _status_part(blocks, ending)))


def _early_close(
    declarations: int, after: int, blank: str, closes: int, attack_at: int = 30
) -> str:
    # The parts p0..p(n-1), a close delimiter after part `after` (-1 is straight after
    # the open delimiter), `closes` of them in a row, the rest of the parts behind it.
    # The part at attack_at carries an attack (-1: none, the clean twin).
    parts = [
        f"--B1{blank}\r\n"
        f'Content-Disposition: form-data; name="p{index}"\r\n'
        "Content-Type: message/rfc822\r\n\r\n"
        f"Subject: s\r\n\r\n{_ATTACK if index == attack_at else 'x'}\r\n"
        for index in range(declarations)
    ]
    close = f"--B1--{blank}\r\n" * closes
    if after < 0:
        return f"--B1{blank}\r\n" + close + "".join(parts) + "--B1--\r\n"
    kept, rest = "".join(parts[: after + 1]), "".join(parts[after + 1 :])
    return kept + close + rest + "--B1--\r\n"


_CLOSE_AT = [-1, 0, 1, 32, 64]


@pytest.mark.parametrize("declarations", [65, 801])
@pytest.mark.parametrize("after", _CLOSE_AT)
@pytest.mark.parametrize("blank", ["", " ", "\t"])
@pytest.mark.parametrize("closes", [1, 2])
def test_a_close_delimiter_inside_the_parts_ends_them_as_the_standard_parser_does(
    declarations: int, after: int, blank: str, closes: int
) -> None:
    _assert_leaves_equal(_early_close(declarations, after, blank, closes))


@pytest.mark.parametrize("after", [-1, 64])
def test_a_close_delimiter_among_five_thousand_parts_equals_the_standard_parser(
    after: int,
) -> None:
    _assert_leaves_equal(_early_close(5000, after, "", 1))


@pytest.mark.parametrize("after", _CLOSE_AT)
@pytest.mark.parametrize("closes", [1, 2])
def test_a_close_delimiter_inside_a_nested_level_equals_the_standard_parser(
    after: int, closes: int
) -> None:
    inner = _early_close(65, after, "", closes).replace("B1", "C1")
    text = (
        "--B1\r\nContent-Type: multipart/mixed; boundary=C1\r\n\r\n"
        f"{inner}--B1\r\nContent-Type: text/plain\r\n\r\nafter\r\n--B1--\r\n"
    )
    _assert_leaves_equal(text)


def _post(text: str) -> SyncMockGuardRequest:
    body = text.encode()
    return SyncMockGuardRequest(
        method="POST",
        path="/upload",
        headers={"content-type": _CONTENT_TYPE, "content-length": str(len(body))},
        body_content=body,
    )


@pytest.mark.parametrize(
    ("after", "attack_at"),
    [(-1, 0), (-1, 30), (-1, 64), (1, 0), (32, 30), (64, 64)],
)
def test_a_kept_attack_part_is_detected_and_its_clean_twin_is_not(
    after: int, attack_at: int
) -> None:
    config = SyncSecurityConfig(enable_redis=False)
    attacked = _early_close(65, after, "", 1, attack_at)
    clean = _early_close(65, after, "", 1, -1)
    reference = _reference(attacked)
    assert reference is not None
    assert sum(_ATTACK in str(leaf[2]) for leaf in reference) == 1
    assert (detect_penetration_attempt(_post(attacked), config)).is_threat
    assert not (detect_penetration_attempt(_post(clean), config)).is_threat


@pytest.mark.parametrize(
    ("seed", "cases", "with_status"), [(1, 1500, True), (2, 2000, False)]
)
def test_random_multipart_trees_past_the_shallow_cap_equal_the_standard_leaves(
    seed: int, cases: int, with_status: bool
) -> None:
    generator = RandomMultipartTrees(seed, with_status)
    different: list[tuple[int, str]] = []
    for case in range(cases):
        content_type, text = generator.case()
        surrogates = any("\udc80" <= char <= "\udcff" for char in text)
        policy = _TextHeadersPolicy() if surrogates else compat32
        try:
            message = Parser(policy=policy).parsestr(
                f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n{text}"
            )
        except RecursionError:
            continue
        reference = (
            _shape([part for part in message.walk() if not part.is_multipart()])
            if message.is_multipart()
            else None
        )
        for wire in (text, text.encode("utf-8", "surrogateescape")):
            leaves = _multipart_leaf_parts(wire, content_type)
            if (None if leaves is None else _shape(leaves)) != reference:
                different.append((case, type(wire).__name__))
    assert different == []


# Header blocks of the last part, each with the path the type decision must take: the
# plain message/rfc822 shortcut, or the headers-only parse; the type is the standard's
# either way. None is a block the pattern is never asked about (no "message" in it).
_MESSAGE_HEADER_BLOCKS = {
    "plain": ("Content-Type: message/rfc822", "shortcut"),
    "upper_case_type": ("Content-Type: MESSAGE/RFC822", "shortcut"),
    "title_case_type": ("Content-Type: Message/Rfc822", "shortcut"),
    "upper_case_name": ("CONTENT-type: message/rfc822", "shortcut"),
    "named_header_before": ("X-A: b\r\ncontent-TYPE:\tMessage/RFC822 ", "shortcut"),
    "later_type_differs": (
        "Content-Type: message/rfc822\r\nContent-Type: text/plain",
        "shortcut",
    ),
    "surrogate_header_before": (
        "X-A: \udcff\udcfe\r\nContent-Type: message/rfc822",
        "shortcut",
    ),
    "obs_folded_type": ("Content-Type:\r\n message/rfc822", "parse"),
    "folded_parameter": ("Content-Type: message/rfc822\r\n ; x=y", "parse"),
    "folded_word_after_type": ("Content-Type: message/rfc822\r\n x", "parse"),
    "earlier_type_differs": (
        "Content-Type: text/plain\r\nContent-Type: message/rfc822",
        "parse",
    ),
    "type_parameter": ("Content-Type: message/rfc822; x=y", "parse"),
    "leading_blank": (" Content-Type: message/rfc822", "parse"),
    "blank_before_colon": ("Content-Type : message/rfc822", "parse"),
    "comment": ("Content-Type: message/rfc822 (note)", "parse"),
    "encoded_word": ("Content-Type: =?utf-8?q?message/rfc822?=", "parse"),
    "longer_subtype": ("Content-Type: message/rfc8222", "parse"),
    "line_before_is_no_header": ("no colon\r\nContent-Type: message/rfc822", "parse"),
    "from_line_before": ("From x\r\nContent-Type: message/rfc822", "parse"),
    "delivery_status": ("Content-Type: message/delivery-status", "parse"),
    "text": ("Content-Type: text/plain", None),
    "disposition_only": ('Content-Disposition: form-data; name="f"', None),
    "non_ascii_name": (
        'X-\u00e9: v\u00e9\r\nContent-Disposition: form-data; name="\u00e9"',
        None,
    ),
}
_AFTER_HEADERS = ["\r\n\r\n", "\n\n", "\r\r", "\r\n\n", "\r\n \r\n\r\n"]


def _spy_on_the_message_headers_shortcut(
    monkeypatch: pytest.MonkeyPatch,
) -> list[bool]:
    matched: list[bool] = []
    real = body_form_scan._PLAIN_MESSAGE_HEADERS

    class _Spy:
        @staticmethod
        def match(text: str, pos: int, endpos: int) -> object:
            found = real.match(text, pos, endpos)
            matched.append(found is not None)
            return found

    monkeypatch.setattr(body_form_scan, "_PLAIN_MESSAGE_HEADERS", _Spy)
    return matched


def _attack_leaves(parts: list[Message]) -> int:
    return sum(_ATTACK in str(getattr(part, "_payload", "")) for part in parts)


@pytest.mark.parametrize("ending", ["crlf", "lf", "cr"])
@pytest.mark.parametrize("after_headers", _AFTER_HEADERS)
@pytest.mark.parametrize("name", list(_MESSAGE_HEADER_BLOCKS))
def test_the_message_headers_shortcut_decides_the_type_as_the_standard_parser_does(
    monkeypatch: pytest.MonkeyPatch, name: str, after_headers: str, ending: str
) -> None:
    header, path = _MESSAGE_HEADER_BLOCKS[name]
    last = f"--B1\r\n{header}{after_headers}Subject: s\r\n\r\n{_ATTACK}\r\n--B1--\r\n"
    text = _line_ends(_padded(65, last), ending)
    reference = _reference(text)
    assert reference is not None
    matched = _spy_on_the_message_headers_shortcut(monkeypatch)
    for wire in (text, text.encode("utf-8", "surrogateescape")):
        matched.clear()
        leaves = _multipart_leaf_parts(wire, _CONTENT_TYPE)
        assert leaves is not None
        assert [part.get_content_type() for part in leaves] == [
            leaf[0] for leaf in reference
        ]
        assert _attack_leaves(leaves) == sum(
            _ATTACK in str(leaf[2]) for leaf in reference
        )
        assert _shape(leaves) == reference
        # the 65 padding parts reach the pattern; the last part does only if it names
        # a message or a multipart at all
        assert (len(matched) == 66) == (path is not None)
        if after_headers == "\r\n\r\n" and ending == "crlf" and path is not None:
            assert matched[-1] == (path == "shortcut")


@pytest.mark.parametrize("ending", ["crlf", "lf", "cr"])
@pytest.mark.parametrize("name", ["plain", "upper_case_type", "type_parameter"])
def test_a_type_line_ending_the_block_with_no_line_end_equals_the_standard_parser(
    monkeypatch: pytest.MonkeyPatch, name: str, ending: str
) -> None:
    header, path = _MESSAGE_HEADER_BLOCKS[name]
    text = _line_ends(_padded(65, f"--B1\r\n{header}"), ending)
    reference = _reference(text)
    assert reference is not None
    matched = _spy_on_the_message_headers_shortcut(monkeypatch)
    for wire in (text, text.encode("utf-8", "surrogateescape")):
        matched.clear()
        leaves = _multipart_leaf_parts(wire, _CONTENT_TYPE)
        assert leaves is not None
        assert _shape(leaves) == reference
        assert len(matched) == 66
        assert matched[-1] == (path == "shortcut")


_SHAPES_FOR_COST = {
    "status_last_block_plain": lambda n: _padded(
        n, _status_part(["Rep"], "\r\n--B1--\r\n")
    ),
    "close_after_open": lambda n: _early_close(n, -1, "", 1),
    "close_after_part_0": lambda n: _early_close(n, 0, "", 1),
    "close_after_part_64": lambda n: _early_close(n, 64, "", 1),
}


_PACKAGE = body_form_scan.__name__.removesuffix("._utils.body_form_scan")


def _costs_of_both(
    body: str, form: str, cap: int | None
) -> tuple[dict[str, int], dict[str, int], bool]:
    # One fresh process per side (tests/multipart_measure_child.py), the request run
    # once unmeasured and then measured through the engine's own entry: its peak
    # allocated bytes, and the Python and C calls it makes.
    cell = {"label": "cell", "body": body, "form": form, "cap": cap}
    ((ours, reference),) = run_both(_PACKAGE, [cell])
    assert ours["cap_line"] == reference["cap_line"]
    return ours, reference, ours["cap_line"]


def _assert_no_more_calls_than_the_reference(
    label: str, ours: dict[str, int], reference: dict[str, int]
) -> None:
    calls = ours["calls"] - reference["calls"]
    print(f"MARGIN {label} calls {calls}")
    assert calls <= 0


@pytest.mark.parametrize("declarations", [65, 600, 800, 5000])
@pytest.mark.parametrize("shape", list(_SHAPES_FOR_COST))
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_a_scan_makes_no_more_calls_than_the_standard_parse_of_441ad1fb(
    declarations: int, shape: str, form: str
) -> None:
    ours, reference, cap_line = _costs_of_both(
        _SHAPES_FOR_COST[shape](declarations), form, None
    )

    _assert_no_more_calls_than_the_reference(
        f"{shape} {declarations} {form}", ours, reference
    )
    assert not cap_line


@pytest.mark.parametrize(
    ("fields", "empties", "cap", "cap_line"),
    [
        (126, 1, None, False),
        (127, 0, None, True),
        (127, 0, 513, False),
        (127, 0, 512, True),
        (3, 0, 2, True),
    ],
    ids=["below-cap", "past-cap", "at-cap", "one-over-a-config-cap", "floor-cap"],
)
def test_a_request_at_or_past_the_value_cap_makes_no_more_calls_than_the_standard_parse(
    fields: int, empties: int, cap: int | None, cap_line: bool
) -> None:
    # the engine counts 4 values for a field part, 2 for an empty one, 5 for the
    # request: 511 and 513 values under the default cap of 512
    text = "".join(
        f'--B1\r\nContent-Disposition: form-data; name="f{i}"\r\n\r\nv{i}\r\n'
        for i in range(fields)
    ) + "".join(
        f'--B1\r\nContent-Disposition: form-data; name="e{i}"\r\n\r\n\r\n'
        for i in range(empties)
    )

    ours, reference, seen = _costs_of_both(text + "--B1--\r\n", "bytes", cap)

    _assert_no_more_calls_than_the_reference(
        f"values {fields}+{empties} cap {cap}", ours, reference
    )
    assert seen is cap_line
