import pytest

from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body

_ROOT = "B1"
_CONTENT_TYPE = f"multipart/form-data; boundary={_ROOT}"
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
