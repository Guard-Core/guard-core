from email.message import Message
from email.parser import Parser
from email.policy import compat32

import pytest

from guard_core._utils import body_form_scan
from guard_core._utils.body_form_scan import _multipart_leaf_parts
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body

_ROOT = "R0"
_CONTENT_TYPE = f"multipart/form-data; boundary={_ROOT}"
_ATTACK = "<script>alert(1)</script>"
_NL = "\r\n"


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _pad(count: int, nl: str = _NL) -> str:
    # message/rfc822 parts: each one is a nested declaration the shallow check counts
    return "".join(
        f"--{_ROOT}{nl}Content-Type: message/rfc822{nl}{nl}Subject: s{nl}{nl}x{nl}"
        for _ in range(count)
    )


def _status_part(block: str, nl: str = _NL) -> str:
    return (
        f"--{_ROOT}{nl}Content-Type: message/delivery-status{nl}{nl}{block}"
        f"--{_ROOT}--{nl}"
    )


def _blocks(nl: str = _NL) -> dict[str, str]:
    # Status blocks the standard parser gives a list payload (a message or multipart
    # type) or parses past a bad header line; the attack sits where only a walk of the
    # block's own parts reaches it.
    return {
        "rfc822_bad_line": f"Content-Type: message/rfc822{nl}bad line{nl}{_ATTACK}{nl}",
        "rfc822_second_line": f"Content-Type: message/rfc822{nl}{_ATTACK}{nl}",
        "rfc822_header_in_body": (
            f"Content-Type: message/rfc822{nl}bad{nl}X-A: {_ATTACK}{nl}"
        ),
        "rfc822_after_blank": (
            f"Content-Type: message/rfc822{nl}Reporting-MTA: dns;x{nl}{nl}{_ATTACK}{nl}"
        ),
        "mixed_no_blank": (
            f"Content-Type: multipart/mixed; boundary=ZZ{nl}bad{nl}--ZZ{nl}"
            f"X-A: {_ATTACK}{nl}--ZZ--{nl}"
        ),
        "mixed_leaf_body": (
            f"Content-Type: multipart/mixed; boundary=ZZ{nl}bad{nl}--ZZ{nl}"
            f"Content-Type: text/plain{nl}{nl}{_ATTACK}{nl}--ZZ--{nl}"
        ),
        "external_body": f"Content-Type: message/external-body{nl}bad{nl}{_ATTACK}{nl}",
        "partial": f"Content-Type: message/partial{nl}bad{nl}{_ATTACK}{nl}",
        "plain_control": f"Reporting-MTA: dns;x{nl}bad line{nl}X-Y: {_ATTACK}{nl}",
    }


_BLOCK_NAMES = list(_blocks())


async def _detected(raw: str | bytes) -> bool:
    detected, _trigger, _threats = await _scan_multipart_body(
        raw, _CONTENT_TYPE, set(), None, "127.0.0.1", "c", "WARNING"
    )
    return detected


@pytest.mark.parametrize("form", ["str", "bytes"])
@pytest.mark.parametrize("pad", [0, 64, 65, 801])
@pytest.mark.parametrize("name", _BLOCK_NAMES)
async def test_a_status_blocks_inner_content_is_scanned_at_every_declaration_count(
    name: str, pad: int, form: str
) -> None:
    body = _pad(pad) + _status_part(_blocks()[name])
    assert await _detected(body if form == "str" else body.encode()) is True


@pytest.mark.parametrize("pad", [0, 65])
@pytest.mark.parametrize("name", _BLOCK_NAMES)
async def test_a_status_blocks_inner_content_is_scanned_with_lf_endings(
    name: str, pad: int
) -> None:
    body = _pad(pad, "\n") + _status_part(_blocks("\n")[name], "\n")
    assert await _detected(body) is True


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


def _reference(text: str) -> list[tuple[object, ...]]:
    message = Parser(policy=compat32).parsestr(
        f"Content-Type: {_CONTENT_TYPE}\r\nMIME-Version: 1.0\r\n\r\n{text}"
    )
    return _shape([part for part in message.walk() if not part.is_multipart()])


@pytest.mark.parametrize("nl", ["\r\n", "\n"], ids=["crlf", "lf"])
@pytest.mark.parametrize("pad", [0, 65])
@pytest.mark.parametrize("name", _BLOCK_NAMES)
def test_the_leaves_of_a_status_block_equal_the_standard_parsers_with_its_last_eol(
    name: str, pad: int, nl: str
) -> None:
    body = _pad(pad, nl) + _status_part(_blocks(nl)[name], nl)
    leaves = _multipart_leaf_parts(body, _CONTENT_TYPE)
    assert leaves is not None
    assert _shape(leaves) == _reference(body)


def _nested_status_block(depth: int) -> str:
    # One status block holding a multipart nested `depth` levels deep, with no blank
    # line anywhere (a blank line would end the block); the attack is in a header of
    # the innermost part.
    body = f"--B{depth}{_NL}X-A: {_ATTACK}{_NL}--B{depth}--{_NL}"
    for level in range(depth - 1, 0, -1):
        body = (
            f"--B{level}{_NL}Content-Type: multipart/mixed; "
            f"boundary=B{level + 1}{_NL}{body}--B{level}--{_NL}"
        )
    return f"Content-Type: multipart/mixed; boundary=B1{_NL}{body}"


@pytest.mark.parametrize("form", ["str", "bytes"])
@pytest.mark.parametrize("depth", [1, 200, 900, 3000])
async def test_a_status_block_nesting_multipart_is_scanned_at_every_depth(
    depth: int, form: str
) -> None:
    body = _pad(65) + _status_part(_nested_status_block(depth))
    # the walk itself finds the leaf: a recursive descent would end in RecursionError
    # (the walk then returns None and the text scan is what flags the body)
    assert _multipart_leaf_parts(body, _CONTENT_TYPE) is not None
    assert await _detected(body if form == "str" else body.encode()) is True


def test_the_walks_caps_are_where_they_were_at_depth_900() -> None:
    # The descent is iterative and goes back to the walk's own splitter: the nesting
    # caps are the same, no RecursionError reaches the caller, the text leaves in front
    # of the status part are the ones the walk gives without it, and the innermost
    # part of the nested block is the one leaf more.
    assert body_form_scan._SHALLOW_NESTING == 64
    assert body_form_scan._MULTIPART_MAX_NESTING == 800
    padded = _pad(65)
    with_status = _multipart_leaf_parts(
        padded + _status_part(_nested_status_block(900)), _CONTENT_TYPE
    )
    without_status = _multipart_leaf_parts(padded + f"--{_ROOT}--{_NL}", _CONTENT_TYPE)
    assert with_status is not None and without_status is not None
    assert _shape(with_status[: len(without_status)]) == _shape(without_status)
    assert len(with_status) == len(without_status) + 1
    assert _ATTACK in str(with_status[-1]["X-A"])
