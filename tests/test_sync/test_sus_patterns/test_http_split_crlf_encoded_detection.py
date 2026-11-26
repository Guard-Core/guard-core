import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers.suspatterns_handler import sus_patterns_handler

_CONTEXTS = ["header", "query_param", "url_path", "request_body"]


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SyncSecurityConfig())


LITERAL_VECTORS = [
    pytest.param("\r\nLocation: https://evil.example/", id="crlf_location"),
    pytest.param("\n\n\nSet-Cookie: x=y", id="blankline_set_cookie"),
    pytest.param("\n\tHTTP/1.0 200 OK", id="newline_tab_http"),
    pytest.param("\nHTTP/1.1 500", id="newline_http"),
]

ENCODED_VECTORS = [
    pytest.param("%0d%0aLocation:%20https://evil.example/", id="crlf_location"),
    pytest.param("%0a%0a%0aSet-Cookie:%20x=y", id="blankline_set_cookie"),
    pytest.param("%0a%09HTTP/1.0%20200%20OK", id="newline_tab_http"),
    pytest.param("%0aHTTP/1.1%20500", id="newline_http"),
]

DOUBLE_ENCODED_VECTORS = [
    pytest.param("%250d%250aSet-Cookie:%20x=y", id="double_encoded_set_cookie"),
    pytest.param("%250d%250aLocation:%20https://evil.example/", id="double_location"),
]


def _http_split_flagged(value: str, context: str) -> bool:
    result = sus_patterns_handler.detect(
        content=value, ip_address="203.0.113.9", context=context
    )
    return any(threat.get("category") == "http_split" for threat in result["threats"])


@pytest.mark.parametrize("context", _CONTEXTS)
@pytest.mark.parametrize("value", LITERAL_VECTORS)
def test_literal_crlf_forms_stay_detected_in_every_context(
    value: str, context: str
) -> None:
    assert _http_split_flagged(value, context) is True


@pytest.mark.parametrize("context", _CONTEXTS)
@pytest.mark.parametrize("value", ENCODED_VECTORS)
def test_percent_encoded_crlf_forms_are_detected_in_every_context(
    value: str, context: str
) -> None:
    assert _http_split_flagged(value, context) is True


@pytest.mark.parametrize("context", _CONTEXTS)
@pytest.mark.parametrize("value", DOUBLE_ENCODED_VECTORS)
def test_double_encoded_crlf_forms_are_detected_in_every_context(
    value: str, context: str
) -> None:
    assert _http_split_flagged(value, context) is True


@pytest.mark.parametrize("context", _CONTEXTS)
@pytest.mark.parametrize(
    "value",
    [
        pytest.param("a%20b", id="encoded_space"),
        pytest.param("%0d%0a", id="encoded_crlf_alone"),
        pytest.param("a%0d%0aLocation", id="encoded_crlf_name_without_colon"),
    ],
)
def test_benign_encoded_values_do_not_fire_http_split(value: str, context: str) -> None:
    assert _http_split_flagged(value, context) is False
