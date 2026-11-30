import tracemalloc

import pytest

from guard_core._utils.honeypot_fields import multipart_has_filled_trap
from guard_core._utils.request_logging import redact_blob_preview_for_display
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body, detect_penetration_attempt
from tests.conftest import MockGuardRequest

_CONTENT_TYPE = "multipart/form-data; boundary=B1"
_TRAP = "website"
_TRAP_HEADER = b'Content-Disposition: form-data; name="website"'
_PAYLOAD = b"<script>alert(1)</script>"
_CLEAN = b"hello world"


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _nested_bytes(
    depth: int, leaf_headers: bytes, leaf: bytes, trap_level: int | None = None
) -> bytes:
    # Each level holds one container part; trap_level adds a sibling leaf that fills the
    # trap field ahead of that level's container.
    body = b"--B%d\r\n%s\r\n\r\n%s\r\n--B%d--\r\n" % (depth, leaf_headers, leaf, depth)
    for level in range(depth - 1, 0, -1):
        trap = b""
        if level == trap_level:
            trap = b"--B%d\r\n%s\r\n\r\nbot-filled\r\n" % (level, _TRAP_HEADER)
        body = (
            trap
            + b"--B%d\r\nContent-Type: multipart/mixed; boundary=B%d\r\n\r\n"
            % (level, level + 1)
            + body
            + b"--B%d--\r\n" % level
        )
    return body


def _request(raw: bytes) -> MockGuardRequest:
    headers = {"content-length": str(len(raw)), "content-type": _CONTENT_TYPE}
    return MockGuardRequest(body_content=raw, headers=headers)


@pytest.mark.parametrize("depth", [801, 850, 1200, 5000])
@pytest.mark.parametrize("placement", ["innermost", "middle", "outermost"])
def test_trap_filled_past_the_cap_is_found(depth: int, placement: str) -> None:
    trap_level = {"innermost": None, "middle": depth // 2, "outermost": 1}[placement]
    leaf_headers = b"" if trap_level is not None else _TRAP_HEADER
    body = _nested_bytes(depth, leaf_headers, b"bot-filled", trap_level)
    assert multipart_has_filled_trap(body, _CONTENT_TYPE, {_TRAP}) is True


@pytest.mark.parametrize("depth", [300, 1000])
@pytest.mark.parametrize(
    "content",
    [
        b'name="website"\r\n\r\nbot-filled',
        b'--x\r\nContent-Disposition: form-data; name="website"\r\n\r\nvalue',
    ],
)
def test_trap_name_in_a_part_content_is_not_a_filled_trap(
    depth: int, content: bytes
) -> None:
    file_headers = b'Content-Disposition: form-data; name="file"; filename="a.txt"'
    body = _nested_bytes(depth, file_headers, content)
    assert multipart_has_filled_trap(body, _CONTENT_TYPE, {_TRAP}) is False


_HEADER_SHAPES = {
    "raw_0xff": b"\xff",
    "non_ascii": b"\xc3\xa9",
    "non_ascii_and_raw_0xff": b"\xc3\xa9\xff",
}
_HEADER_NAMES = {
    "content_type": b'Content-Type: text/plain; charset="%s"',
    "content_disposition": b'Content-Disposition: form-data; name="a"; note="%s"',
    "content_transfer_encoding": b"Content-Transfer-Encoding: 7bit%s",
}


@pytest.mark.parametrize("depth", [1, 3, 801])
@pytest.mark.parametrize("header", list(_HEADER_NAMES))
@pytest.mark.parametrize("shape", list(_HEADER_SHAPES))
async def test_part_header_with_non_ascii_bytes_is_scanned_like_an_ascii_header(
    depth: int, header: str, shape: str
) -> None:
    template = _HEADER_NAMES[header]
    odd = _nested_bytes(depth, template % _HEADER_SHAPES[shape], _PAYLOAD)
    plain = _nested_bytes(depth, template % b"x", _PAYLOAD)
    odd_result = await detect_penetration_attempt(_request(odd), SecurityConfig())
    plain_result = await detect_penetration_attempt(_request(plain), SecurityConfig())
    assert odd_result.is_threat is True
    assert odd_result.threat_categories == plain_result.threat_categories


@pytest.mark.parametrize("depth", [1, 3, 801])
@pytest.mark.parametrize("header", list(_HEADER_NAMES))
@pytest.mark.parametrize("shape", list(_HEADER_SHAPES))
async def test_clean_part_with_non_ascii_header_bytes_is_not_a_threat(
    depth: int, header: str, shape: str
) -> None:
    template = _HEADER_NAMES[header]
    body = _nested_bytes(depth, template % _HEADER_SHAPES[shape], _CLEAN)
    result = await detect_penetration_attempt(_request(body), SecurityConfig())
    assert result.is_threat is False


@pytest.mark.parametrize("depth", [1000, 5000])
def test_deep_multipart_body_passes_the_log_redaction_path(depth: int) -> None:
    body = _nested_bytes(depth, b"Content-Type: text/plain", _PAYLOAD).decode()
    preview = redact_blob_preview_for_display(body, frozenset(), frozenset())
    assert isinstance(preview, str)
    assert len(preview) > 0


def _flat_body_with_declarations(count: int, where: str) -> str:
    # An excluded field holding an attack, then many lines the declaration count sees
    # that start no nested parse: message/rfc822 parts, or such lines in a file.
    parts = [
        '--B0\r\nContent-Disposition: form-data; name="skipme"\r\n\r\n'
        "<script>alert(1)</script>\r\n"
    ]
    if where == "file_content":
        filler = "\r\n".join(
            "Content-Type: text/plain; note=message" for _ in range(count)
        )
        parts.append(
            '--B0\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n'
            "Content-Type: text/plain\r\n\r\n" + filler + "\r\n"
        )
    else:
        parts.extend(
            f'--B0\r\nContent-Disposition: form-data; name="f{index}"\r\n'
            "Content-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\nclean\r\n"
            for index in range(count)
        )
    parts.append("--B0--\r\n")
    return "".join(parts)


@pytest.mark.parametrize("count", [801, 2000])
@pytest.mark.parametrize("where", ["message_parts", "file_content"])
@pytest.mark.parametrize("form", ["str", "bytes"])
async def test_an_excluded_field_stays_excluded_past_the_cap(
    count: int, where: str, form: str
) -> None:
    body = _flat_body_with_declarations(count, where)
    raw: str | bytes = body if form == "str" else body.encode()
    detected, _trigger, _threats = await _scan_multipart_body(
        raw,
        "multipart/form-data; boundary=B0",
        {"skipme"},
        None,
        "127.0.0.1",
        "c",
        "WARNING",
    )
    assert detected is False


async def _peak_of_a_scan(raw: str | bytes, content_type: str) -> int:
    await _scan_multipart_body(raw, content_type, set(), None, "127.0.0.1", "c", None)
    tracemalloc.start()
    try:
        await _scan_multipart_body(
            raw, content_type, set(), None, "127.0.0.1", "c", None
        )
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


@pytest.mark.parametrize("depth", [300, 801, 5000])
@pytest.mark.parametrize("form", ["str", "bytes"])
async def test_a_deep_body_peaks_no_higher_than_twice_a_flat_body_of_its_size(
    depth: int, form: str
) -> None:
    # A walk that kept every level's text held depth times the body (21 MB for 52 KB),
    # and a pattern compiled per level held the whole re cache.
    deep = _nested_bytes(depth, b"Content-Type: text/plain", b"innermost").decode()
    flat = (
        '--B1\r\nContent-Disposition: form-data; name="file"; filename="a.txt"\r\n'
        "Content-Type: text/plain\r\n\r\n"
        + "lorem ipsum " * (len(deep) // 12)
        + "\r\n--B1--\r\n"
    )
    wire = (lambda text: text) if form == "str" else (lambda text: text.encode())
    deep_peak = await _peak_of_a_scan(wire(deep), _CONTENT_TYPE)
    flat_peak = await _peak_of_a_scan(wire(flat), _CONTENT_TYPE)
    assert deep_peak <= 2 * flat_peak
