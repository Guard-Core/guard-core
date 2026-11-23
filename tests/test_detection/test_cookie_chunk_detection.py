import pytest

from guard_core._utils import body_content_scan
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

_CONFIG = SecurityConfig()
_XSS = "<script>alert(1)</script>"


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


class _RepeatingHeaders:
    """Headers that keep a repeated name as separate fields, as ASGI, Tornado and
    HTTP/2 (RFC 9113 section 8.2.3) deliver Cookie."""

    def __init__(self, fields: list[tuple[str, str]]) -> None:
        self._fields = fields

    def items(self) -> list[tuple[str, str]]:
        return list(self._fields)

    def keys(self) -> list[str]:
        return [name for name, _ in self._fields]

    def get(self, key: str, default: str | None = None) -> str | None:
        return next((v for k, v in self._fields if k.lower() == key.lower()), default)

    def __getitem__(self, key: str) -> str:
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def __contains__(self, key: str) -> bool:
        return self.get(key) is not None


def _rejoined(pairs: list[str]) -> list[str]:
    items = [("Accept", "text/html")] + [("Cookie", pair) for pair in pairs]
    return body_content_scan._cookie_values_rejoined(items)


async def _is_threat(cookie: str) -> bool:
    request = MockGuardRequest(headers={"Cookie": cookie})
    return (await detect_penetration_attempt(request, _CONFIG)).is_threat


def _chunks(payload: str, count: int) -> list[str]:
    size = -(-len(payload) // count)
    return [payload[i : i + size] for i in range(0, len(payload), size)]


def _header(chunks: list[str], names: list[str]) -> str:
    return "; ".join(
        f"{name}={chunk}" for name, chunk in zip(names, chunks, strict=True)
    )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cookie",
    [
        "part1=<script>alert(document.cookie; part2=)</script>",
        "part1=1' UNION SELECT username,; part2=password FROM users--",
        "p1=../../../../etc/pa; p2=sswd",
        "p1={{7*7}}{{config.it; p2=ems()}}",
        "a=<scr; b=ipt>alert(1)</scr; c=ipt>",
        "a=1' UNI; b=ON SEL; c=ECT username,pass; d=word FRO; e=M users--",
        "p1=cat /etc/pa; p2=sswd",
    ],
)
async def test_a_payload_split_across_cookie_pairs_is_detected(cookie: str) -> None:
    assert await _is_threat(cookie) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("count", [3, 4, 5])
async def test_chunks_in_reverse_header_order_are_found_in_name_order(
    count: int,
) -> None:
    chunks = _chunks(_XSS, count)
    names = [f"part{i}" for i in range(1, count + 1)]
    cookie = _header(chunks[::-1], names[::-1])
    assert await _is_threat(cookie) is True


@pytest.mark.asyncio
async def test_name_order_reads_digit_runs_as_numbers() -> None:
    chunks = [_XSS[i : i + 2] for i in range(0, len(_XSS), 2)]
    names = [f"part{i}" for i in range(1, len(chunks) + 1)]
    shuffled = sorted(zip(names, chunks, strict=True), key=lambda pair: pair[0])
    cookie = _header([c for _, c in shuffled], [n for n, _ in shuffled])
    assert await _is_threat(cookie) is True


def test_name_order_sorts_part2_before_part10() -> None:
    pairs = ["part10=C", "part2=B", "part1=A"]
    assert _rejoined(pairs) == ["CBA", "ABC"]


def test_equal_joins_are_scanned_once() -> None:
    assert _rejoined(["a=1", "b=2"]) == ["12"]


def test_a_pair_with_no_equals_sign_is_a_value() -> None:
    assert _rejoined(["a=1", "script>", "b=2"]) == ["1script>2"]


@pytest.mark.asyncio
async def test_a_pair_with_no_equals_sign_joins_into_the_split() -> None:
    assert await _is_threat("a=<scr; ipt>alert(1)</script>; b=2") is True


@pytest.mark.asyncio
async def test_a_split_that_arrives_in_a_third_order_is_not_detected() -> None:
    # residual: the joins are header order and name order only
    cookie = "n2=<scr; n3=ipt>; n1=ipt>alert(1)</scr"
    assert await _is_threat(cookie) is False


@pytest.mark.asyncio
async def test_a_split_carried_in_cookie_names_is_not_detected() -> None:
    # residual: the joins hold the values only
    assert await _is_threat("<scr=1; ipt>alert(1)</script>=2") is False


@pytest.mark.asyncio
@pytest.mark.parametrize("fields", [2, 3, 5])
async def test_chunks_sent_one_per_cookie_field_are_detected(fields: int) -> None:
    chunks = _chunks(_XSS, fields)
    pairs = [("Cookie", f"p{i}={c}") for i, c in enumerate(chunks, 1)]
    request = MockGuardRequest()
    request.__dict__["_headers"] = _RepeatingHeaders(pairs)
    assert (await detect_penetration_attempt(request, _CONFIG)).is_threat is True


@pytest.mark.asyncio
async def test_chunks_cut_inside_a_percent_escape_are_rebuilt() -> None:
    cookie = "p1=%3Cscri; p2=pt%3; p3=Ealert(1)%3C/script%3E"
    assert await _is_threat(cookie) is True
    reverse = "p3=Ealert(1)%3C/script%3E; p2=pt%3; p1=%3Cscri"
    assert await _is_threat(reverse) is True


@pytest.mark.asyncio
async def test_the_same_values_in_one_cookie_pass() -> None:
    assert await _is_threat("p1=%3Cscri") is False
    assert await _is_threat("p2=pt%3") is False
    assert await _is_threat("p3=Ealert(1)%3C/script") is False


@pytest.mark.asyncio
async def test_an_anchored_row_that_matches_one_pair_is_still_detected() -> None:
    assert await _is_threat("theme=dark; f=/etc/passwd") is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "cookie",
    [
        ".Auth.C1=eyJhbGciOiJIUzI1NiJ9; .Auth.C2=eyJzdWIiOiIxMjM0In0; theme=dark",
        "token=YWJjZGVmZ2hpamtsbW5vcA==; lang=en; _ga=GA1.1.123456789.1792000000",
        "theme=<dark>; q=it's; lang=en",
        "jwt1=eyJhbGciOiJIUzI1NiJ9; jwt2=eyJzdWIiOiIxMjM0In0; jwt3=abc-def_ghi",
        "csrf=9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c; session=abcdef0123456789; theme=system",
        "a=1; script>; b=2",
        "_ga=GA1.2.1; _gid=GA1.2.2; _gat=1; consent=yes; theme=light",
        "sid=9f8a7b6c5d4e; cart=3,4,5; currency=EUR; lang=de-DE",
    ],
)
async def test_benign_multi_cookie_headers_are_not_flagged(cookie: str) -> None:
    assert await _is_threat(cookie) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("pairs", [30, 60])
async def test_joins_past_the_char_cap_follow_the_existing_cap_path(
    pairs: int,
) -> None:
    config = SecurityConfig(detection_max_scan_chars=1024)
    cookie = "; ".join(f"c{i}={'a' * 60}" for i in range(pairs))
    request = MockGuardRequest(headers={"Cookie": cookie})
    result = await detect_penetration_attempt(request, config)
    assert result.is_threat is False
