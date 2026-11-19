"""The full differential of what the floor searches, and the bodies the floor must leave
clean, both recorded on v4.4.0 (WP861 logs: feed.py, DESIGN-C floor.out)."""

import re
from collections.abc import Callable, Iterator

import pytest

from guard_core._utils.penetration_detection import detect_penetration_attempt
from guard_core.handlers import _suspatterns_ssrf_floor as floor
from guard_core.handlers import _suspatterns_views as views_module
from guard_core.handlers._suspatterns_recall_rows import _SSRF_WILDCARD_DNS_RE
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header", "unknown")

FED: list[tuple[str, list[str]]] = [
    (" #127.0.0.1?", ["127.0.0.1?"]),
    ('"169.254.169.254"', ['"169.254.169.254"']),
    ("#x#[::1]?x", ["x [::1]?x"]),
    ("%23localhost?x", ["localhost?x"]),
    ("(10.0.0.1)", ["(10.0.0.1)"]),
    ("../a/a/a/a/a/.ssh/s.crt", ["../a/a/a/a/a/.ssh/s.crt"]),
    ("../a/a/a/a/a/a/a/a/.ssh/s.crt", ["../a/a/a/a/a/a/a/a/.ssh/s.crt"]),
    ("../a/a/a/a/a/x.crt", ["../a/a/a/a/a/x.crt"]),
    ("../a/a/x.crt", ["../a/a/x.crt"]),
    ("../etc/nginx/ssl/example.com.crt", ["../etc/nginx/ssl/example.com.crt"]),
    ("../styles.css", ["../styles.css"]),
    ("../x.crt", ["../x.crt"]),
    ("/*x*/10.0.0.256", ["x 10.0.0.256"]),
    ("////", ["////"]),
    ("//[2001:db8::1%25eth0]/x", ["//[2001:db8::1%eth0]/x"]),
    ("//[::1 ]/x", ["//[::1 ]/x"]),
    ("//[::ffff:808:808]/x", ["//[::ffff:808:808]/x"]),
    ('10.0.0.1"', ['10.0.0.1"']),
    ("10.0.0.1&x", ["10.0.0.1&x"]),
    ("10.0.0.1,", ["10.0.0.1,"]),
    ("127.0.0.1a", ["127.0.0.1a"]),
    ("169.254.169.254,", ["169.254.169.254,"]),
    ("169.254.169.254;", ["169.254.169.254;"]),
    ("@@", ["@@"]),
    ("HTTP://198.51.100.1/", ["HTTP://198.51.100.1/"]),
    ("HTTP://256.256.256.256/", ["HTTP://256.256.256.256/"]),
    ("IPv4 10.0.0.1.2", ["IPv4 10.0.0.1.2"]),
    ("My version is 10.0.0.1x", ["My version is 10.0.0.1x"]),
    ("a --10.0.0.256 b", ["a 10.0.0.256 b"]),
    ("a10.0.0.1", ["a10.0.0.1"]),
    ("a[::1]", ["a[::1]"]),
    ("ftp://999.999.999.999/", ["ftp://999.999.999.999/"]),
    (
        "ftp://metadata.google.internal.evil.com/",
        ["ftp://metadata.google.internal.evil.com/"],
    ),
    ("http://\t", ["http://"]),
    ("http://000127.000.000.001/x", ["http://000127.000.000.001/x"]),
    ("http://1.0.0.0", ["http://1.0.0.0"]),
    ("http://100.128.0.1", ["http://100.128.0.1"]),
    ("http://100.63.255.255/x", ["http://100.63.255.255/x"]),
    ("http://127.0.0.1../", ["http://127.0.0.1../"]),
    ("http://127.0.0.1x", ["http://127.0.0.1x"]),
    ("http://127.0.0.1x/x", ["http://127.0.0.1x/x"]),
    ("http://999.999.999.999/x", ["http://999.999.999.999/x"]),
    ("http://[ ::1]/x", ["http://[ ::1]/x"]),
    ("http://[fe80::1%]/", ["http://[fe80::1%]/"]),
    ("http://localhost../x", ["http://localhost../x"]),
    ("http:\\/\\/8.8.8.8\\/x", ["http:\\/\\/8.8.8.8\\/x"]),
    ("https://user@000127.000.000.001/", ["https://user@000127.000.000.001/"]),
    ("https://user@100.63.255.255/", ["https://user@100.63.255.255/"]),
    ("https://user@8.8.8.8./", ["https://user@8.8.8.8./"]),
    ("https://user@[::ffff:808:808]/", ["https://user@[::ffff:808:808]/"]),
    ("https://user@localhost.example.com/", ["https://user@localhost.example.com/"]),
    ("localhost,", ["localhost,"]),
    ("localhosts", ["localhosts"]),
    ("release v10.0.0.1 notes", ["release v10.0.0.1 notes"]),
    ("section 169.254.1 of the spec", ["section 169.254.1 of the spec"]),
    ("see 8.8.8.8", ["see 8.8.8.8"]),
    ("see example.com. for details", ["see example.com. for details"]),
    ("version 1.2.3.4", ["version 1.2.3.4"]),
]

CLEAN_UNITS = {
    "a": "a",
    "a%2f": "a%2f",
    "ab-": "ab-",
    "at": "//a@",
    "brackets": " [::1",
    "brackets2": " [ab]",
    "colon": "::::",
    "crt": "../a.crt",
    "dotsk": "../ssl/key",
    "dotsp": "../private/",
    "dotted": "1.1.1.1.",
    "dq": "http://a ",
    "esc": ":\\/\\/",
    "ffff": " [::ffff:8.8.8.8]",
    "http": "http://",
    "httpslash": "http:/",
    "ipv6": " [fe80::1%eth",
    "keysdeep": "../a/b/c/d/e/f/g/",
    "keyx": "../x.key.",
    "meta": " metadata",
    "meta2": " metadata.google.int",
    "pct": "%2f%2f",
    "pem": "../.pem",
    "quads": " 1.2.3.4",
    "quads2": " 10.0.0.1?",
    "scheme": "http:",
    "slashes": "// ",
    "slashsp": "// a ",
    "spacedots": ".. / ",
    "tabs": "http:/\t",
    "x.y.z.": "x.y.z.",
    "zone": " [fe80::1%25",
}
CLEAN_BODIES = [
    "a%2f@100000",
    "a%2f@25000",
    "a@100000",
    "a@25000",
    "ab-@100000",
    "ab-@25000",
    "at@100000",
    "at@25000",
    "brackets2@100000",
    "brackets2@25000",
    "brackets@100000",
    "brackets@25000",
    "colon@100000",
    "colon@25000",
    "crt@100000",
    "crt@25000",
    "dotsk@100000",
    "dotsk@25000",
    "dotsp@100000",
    "dotsp@25000",
    "dotted@100000",
    "dotted@25000",
    "dq@100000",
    "dq@25000",
    "esc@100000",
    "esc@25000",
    "ffff@100000",
    "ffff@25000",
    "http@100000",
    "http@25000",
    "httpslash@100000",
    "httpslash@25000",
    "ipv6@100000",
    "ipv6@25000",
    "keysdeep@100000",
    "keysdeep@25000",
    "keyx@100000",
    "keyx@25000",
    "meta2@100000",
    "meta2@25000",
    "meta@100000",
    "meta@25000",
    "pct@100000",
    "pct@25000",
    "pem@100000",
    "pem@25000",
    "quads2@100000",
    "quads2@25000",
    "quads@100000",
    "quads@25000",
    "scheme@100000",
    "scheme@25000",
    "slashes@100000",
    "slashes@25000",
    "slashsp@100000",
    "slashsp@25000",
    "spacedots@100000",
    "spacedots@25000",
    "tabs@100000",
    "tabs@25000",
    "x.y.z.@100000",
    "x.y.z.@25000",
    "zone@100000",
    "zone@25000",
]


class _Scope:
    pass


class _Request:
    url_path = "/probe"
    url_scheme = "https"
    url_full = "https://t/probe"
    method = "POST"
    client_host = "203.0.113.9"

    def __init__(self, body: bytes) -> None:
        self._scope = _Scope()
        self._body = body
        self.query_params: dict[str, str] = {}
        self.headers = {
            "user-agent": "x/1",
            "accept": "*/*",
            "content-type": "text/plain",
            "content-length": str(len(body)),
        }

    def url_replace_scheme(self, scheme: str) -> str:
        return self.url_full

    async def body(self) -> bytes:
        return self._body

    state = property(lambda self: self._scope)
    scope = property(lambda self: {})


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


@pytest.mark.parametrize("context", CONTEXTS)
@pytest.mark.parametrize("text,views", FED, ids=[str(i) for i in range(len(FED))])
async def test_the_floor_is_fed_what_v440_fed_its_rows(
    default_manager: SusPatternsManager,
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    views: list[str],
    context: str,
) -> None:
    seen: set[tuple[int, str]] = set()
    real = floor.floor_matches
    sources = [row.pattern for row, _numeric in floor.FLOOR_ROWS]

    def recording(row: tuple[re.Pattern[str], bool], view: str) -> object:
        seen.add((sources.index(row[0].pattern), view))
        return real(row, view)

    monkeypatch.setattr(views_module, "floor_matches", recording)
    await default_manager.detect(
        content=text, ip_address="203.0.113.9", context=context
    )
    assert seen == {(row, view) for row in range(len(sources)) for view in views}


def _body(name: str) -> bytes:
    unit_name, _, size = name.partition("@")
    n = int(size)
    unit = CLEAN_UNITS[unit_name]
    return (unit * (n // len(unit) + 1))[:n].encode()


@pytest.mark.parametrize("name", CLEAN_BODIES)
async def test_a_body_every_tree_passed_stays_clean_with_the_floor(name: str) -> None:
    config = SecurityConfig(enable_redis=False)
    result = await detect_penetration_attempt(_Request(_body(name)), config)
    assert not (result.is_threat or result.body_read_error is not None)


@pytest.mark.parametrize(
    "name,body",
    [
        (
            "distinct_ipv6",
            lambda n: "".join(f"http://[2001:db8::{i:x}]/ " for i in range(n // 20))[
                :n
            ],
        ),
        ("dense_public_mapped", lambda n: " [::ffff:8.8.8.8]" * (262000 // 17)),
    ],
)
@pytest.mark.parametrize("size", [25_000, 100_000])
async def test_the_ipv6_and_dense_public_bodies_stay_clean(
    name: str, body: Callable[[int], str], size: int
) -> None:
    config = SecurityConfig(enable_redis=False)
    text = body(size)
    result = await detect_penetration_attempt(_Request(text.encode()), config)
    assert not (result.is_threat or result.body_read_error is not None)


@pytest.mark.parametrize("context", CONTEXTS)
async def test_a_wildcard_dns_name_is_flagged_by_its_own_row(
    default_manager: SusPatternsManager, context: str
) -> None:
    """v4.4.0 passes it; f5e81ca9 and this tree
    flag it through _SSRF_WILDCARD_DNS_RE."""
    result = await default_manager.detect(
        content="http://127.0.0.1.nip.io/", ip_address="203.0.113.9", context=context
    )
    assert result["is_threat"] is True
    assert _SSRF_WILDCARD_DNS_RE in {t["pattern"] for t in result["threats"]}
