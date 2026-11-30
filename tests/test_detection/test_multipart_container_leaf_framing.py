from email.message import Message
from email.parser import Parser
from email.policy import compat32

import pytest

from guard_core._utils.body_form_scan import _multipart_leaf_parts
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body

_ROOT = "B1"
_CONTENT_TYPE = f"multipart/form-data; boundary={_ROOT}"
_DEEP = "L" * 60 + "0"
_DEEP_CONTENT_TYPE = f"multipart/form-data; boundary={_DEEP}"
# a body past the shallow-nesting cap goes through the boundary walk, not the parser
_PAD = "".join(
    f"--{_ROOT}\r\nContent-Type: message/rfc822\r\n\r\nSubject: s\r\n\r\nx\r\n"
    for _ in range(66)
)
_FRAMING_LINES = [
    "Content-Type: text/plain",
    'Content-Disposition: form-data; name="a"',
    "Content-Length: 5",
    "Transfer-Encoding: chunked",
]


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _container_leaf_holding(line: str, pad: str) -> str:
    # The child boundary XB2 is carried by no delimiter line, so the part typed
    # multipart has no parts of its own and keeps its text, MIME framing included.
    return (
        pad
        + f"--{_ROOT}\r\nContent-Type: multipart/mixed; boundary=XB2\r\n\r\n"
        + f"--B2\r\n{line}\r\n\r\nclean\r\n--B2--\r\n--{_ROOT}--\r\n"
    )


async def _detected(text: str) -> bool:
    detected, _trigger, _threats = await _scan_multipart_body(
        text, _CONTENT_TYPE, set(), None, "127.0.0.1", "c", "WARNING"
    )
    return detected


@pytest.mark.parametrize("pad", ["", _PAD], ids=["parser", "walk"])
@pytest.mark.parametrize("line", _FRAMING_LINES)
async def test_a_framing_name_in_a_container_leafs_header_block_is_not_a_header(
    line: str, pad: str
) -> None:
    assert await _detected(_container_leaf_holding(line, pad)) is False


@pytest.mark.parametrize("pad", ["", _PAD], ids=["parser", "walk"])
@pytest.mark.parametrize(
    "line",
    ["Set-Cookie: session=evil", "Location: http://evil.test/", "Link: <x>"],
)
async def test_a_set_cookie_line_in_a_container_leafs_header_block_is_flagged(
    line: str, pad: str
) -> None:
    assert await _detected(_container_leaf_holding(line, pad)) is True


@pytest.mark.parametrize("line", _FRAMING_LINES)
async def test_a_framing_name_outside_a_header_block_is_still_counted(
    line: str,
) -> None:
    text = (
        f"--{_ROOT}\r\nContent-Type: multipart/mixed; boundary=XB2\r\n\r\n"
        f"--B2\r\nX-Part: 1\r\n\r\nok\r\n{line}\r\n--B2--\r\n--{_ROOT}--\r\n"
    )
    assert await _detected(text) is True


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


async def test_a_status_block_carries_the_defects_the_standard_parser_gives() -> None:
    # c1c seed 2, case 5 (a 61-character boundary): a status block that declares a
    # multipart type is not closed as a whole parse, so it has no invariant defect.
    pad = "".join(
        f"--{_DEEP}\r\nContent-Type: message/rfc822\r\n\r\nSubject: s\r\n\r\nx\r\n"
        for _ in range(65)
    )
    text = (
        pad
        + f"--{_DEEP}\r\nContent-Type: message/delivery-status\r\n\r\n"
        + "Reporting-MTA: dns;x\r\nContent-Type: multipart/mixed; boundary=ZZ\r\n"
        + f"--{_DEEP}--\r\n"
    )
    for raw in (text, text.encode()):
        leaves = _multipart_leaf_parts(raw, _DEEP_CONTENT_TYPE)
        assert leaves is not None
        message = Parser(policy=compat32).parsestr(
            f"Content-Type: {_DEEP_CONTENT_TYPE}\r\nMIME-Version: 1.0\r\n\r\n{text}"
        )
        reference = [part for part in message.walk() if not part.is_multipart()]
        assert _shape(leaves) == _shape(reference)


_HEADER_LINES_FILE = (
    '--B1\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n'
    "Content-Type: text/plain\r\n\r\n"
    "Content-Type: text/plain; note=a\r\nContent-Type: text/plain; note=b\r\n"
    "--B1--\r\n"
)


async def test_a_file_of_header_lines_is_clean_with_its_boundaries() -> None:
    assert await _detected(_HEADER_LINES_FILE) is False


async def test_a_body_with_no_boundaries_is_scanned_as_one_text_and_flagged() -> None:
    # Intended: with no part boundaries the fallback has no file part to tell apart,
    # so the listed-header row reads the header-looking lines (detection over a false
    # positive on a blob that has no boundaries).
    detected, _trigger, _threats = await _scan_multipart_body(
        _HEADER_LINES_FILE,
        "multipart/form-data; boundary=NOT-IN-THE-BODY",
        set(),
        None,
        "127.0.0.1",
        "c",
        "WARNING",
    )
    assert detected is True
