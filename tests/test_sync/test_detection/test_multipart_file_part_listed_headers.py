import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.sync.utils import _scan_multipart_body, detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest

_BOUNDARY = "B1"
_CONTENT_TYPE = f"multipart/form-data; boundary={_BOUNDARY}"
_FILE = 'form-data; name="file"; filename="notes.txt"'
_FIELD = 'form-data; name="note"'
_HEADER_LINE = "Content-Type: text/plain; note=message"
_SET_COOKIE = "x\r\nSet-Cookie: a=b"
_TWO_VALUES = SyncSecurityConfig(detection_max_scan_values=2)


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SyncSecurityConfig())


def _part(disposition: str, content: str, content_type: str = "text/plain") -> str:
    return (
        f"--{_BOUNDARY}\r\nContent-Disposition: {disposition}\r\n"
        f"Content-Type: {content_type}\r\n\r\n{content}\r\n"
    )


def _body(*parts: str) -> str:
    return "".join(parts) + f"--{_BOUNDARY}--\r\n"


def _header_lines(count: int) -> str:
    return "\r\n".join([_HEADER_LINE] * count)


def _request_detected(body: str, config: SyncSecurityConfig | None = None) -> bool:
    raw = body.encode()
    headers = {"content-length": str(len(raw)), "content-type": _CONTENT_TYPE}
    request = SyncMockGuardRequest(body_content=raw, headers=headers)
    result = detect_penetration_attempt(request, config or SyncSecurityConfig())
    return result.is_threat


def _body_detected(body: str, form: str) -> bool:
    raw: str | bytes = body.encode() if form == "bytes" else body
    detected, _trigger, _threats = _scan_multipart_body(
        raw, _CONTENT_TYPE, set(), None, "127.0.0.1", "c", None
    )
    return detected


@pytest.mark.parametrize("count", [3, 801, 2000])
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_a_file_part_of_header_shaped_lines_is_clean(count: int, form: str) -> None:
    body = _body(_part(_FILE, _header_lines(count)))
    assert _request_detected(body) is False
    assert _body_detected(body, form) is False


@pytest.mark.parametrize("count", [3, 801])
def test_a_file_part_after_other_parts_is_clean(count: int) -> None:
    body = _body(
        _part(_FIELD, "hello"), _part(_FILE, _header_lines(count)), _part(_FIELD, "x")
    )
    assert _request_detected(body) is False


def test_a_quoted_printable_file_part_of_header_lines_is_clean() -> None:
    content = "Content-Type: text/plain; note=3Dmessage\r\n" * 3
    body = _body(
        f"--{_BOUNDARY}\r\nContent-Disposition: {_FILE}\r\n"
        f"Content-Transfer-Encoding: quoted-printable\r\n\r\n{content}\r\n"
    )
    assert _request_detected(body) is False


@pytest.mark.parametrize("count", [3, 801])
def test_a_file_part_past_the_scan_budget_is_clean(count: int) -> None:
    body = _body(_part(_FILE, _header_lines(count)))
    assert _request_detected(body, _TWO_VALUES) is False


@pytest.mark.parametrize(
    "content",
    [
        _SET_COOKIE,
        "x\r\nLocation: http://example.test/",
        "x\r\nHTTP/1.1 200 OK",
        f"{_header_lines(3)}\r\nSet-Cookie: a=b",
    ],
)
def test_a_file_part_keeps_the_v440_response_split_forms_flagged(
    content: str,
) -> None:
    assert _request_detected(_body(_part(_FILE, content))) is True


def test_a_file_part_past_the_scan_budget_keeps_set_cookie_flagged() -> None:
    body = _body(_part(_FILE, _SET_COOKIE))
    assert _request_detected(body, _TWO_VALUES) is True


@pytest.mark.parametrize("content_type", ["text/plain", "application/octet-stream"])
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_a_form_field_value_carrying_crlf_and_set_cookie_is_flagged(
    content_type: str, form: str
) -> None:
    body = _body(_part(_FIELD, _SET_COOKIE, content_type))
    assert _request_detected(body) is True
    assert _body_detected(body, form) is True


@pytest.mark.parametrize("count", [3, 801, 2000])
@pytest.mark.parametrize("content_type", ["text/plain", "application/octet-stream"])
@pytest.mark.parametrize("form", ["str", "bytes"])
def test_a_form_field_of_header_shaped_lines_is_flagged_whatever_it_declares(
    count: int, content_type: str, form: str
) -> None:
    body = _body(_part(_FIELD, _header_lines(count), content_type))
    assert _request_detected(body) is True
    assert _body_detected(body, form) is True


@pytest.mark.parametrize("count", [3, 801])
def test_a_part_named_by_its_content_type_only_is_not_a_file(count: int) -> None:
    body = _body(
        f"--{_BOUNDARY}\r\nContent-Disposition: {_FIELD}\r\n"
        'Content-Type: text/plain; name="notes.txt"\r\n\r\n'
        f"{_header_lines(count)}\r\n"
    )
    assert _request_detected(body) is True


def test_a_form_field_past_the_scan_budget_keeps_header_lines_flagged() -> None:
    body = _body(_part(_FIELD, _header_lines(3)))
    assert _request_detected(body, _TWO_VALUES) is True


@pytest.mark.parametrize(
    "filename", ["a\r\n Set-Cookie: a=b", "a\r\n Content-Type: text/plain"]
)
def test_a_filename_parameter_carrying_crlf_and_a_header_is_flagged(
    filename: str,
) -> None:
    body = _body(_part(f'form-data; name="file"; filename="{filename}"', "hello"))
    assert _request_detected(body) is True


def test_a_part_header_carrying_crlf_and_a_listed_header_is_flagged() -> None:
    body = _body(
        f"--{_BOUNDARY}\r\nContent-Disposition: {_FILE}\r\n"
        "X-Note: x\r\n Content-Type: text/plain; note=message\r\n\r\nhello\r\n"
    )
    assert _request_detected(body) is True
