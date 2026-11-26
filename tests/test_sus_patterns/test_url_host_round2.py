"""Round 2 matrix: forms the critic found lost or bypassed after round 1, with the
v4.4.0 verdict first (query, body, path, header; T flagged). Each row is (input,
v4.4.0 verdict, expected verdict); a row whose v4.4.0 verdict flags a context must
keep flagging it unless its cause lies outside the URL host and path-segment code
(KNOWN_OUTSIDE below, each with the file and line of its cause)."""

from collections.abc import Iterator

import pytest

from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header")

# The preprocessor of v4.4.0 dropped a trailing SQL comment marker from every view;
# since bebabe9c the comment-dropped view is scanned by the sqli category only
# (guard_core/handlers/_suspatterns_views.py:259), so a traversal, backup-name or
# double-decoded form that v4.4.0 saw through that stripping is clean.
KNOWN_OUTSIDE = {
    "../etc/passwd -- ",
    "etc/passwd --",
    "x/etc/passwd -- ",
    "a.bak#",
    "%252e%252e%252f2130706433",
}

MATRIX_R2: list[tuple[str, str, str]] = [
    (
        "http://u:" + "p" * 2060 + "@localhost/",
        "TTTT",
        "TTTT",
    ),  # f5e81ca9 TTTT, previous head ----
    (
        "http://a:" + "a:" * 1030 + "@[::1]/",
        "TTTT",
        "TTTT",
    ),  # f5e81ca9 TTTT, previous head ----
    (
        "//" + "a" * 3000 + "@127.0.0.1/x",
        "----",
        "TTTT",
    ),  # f5e81ca9 ----, previous head ----
    ("http://a%3F@[::1]/", "TTTT", "TTTT"),  # f5e81ca9 TTTT, previous head ----
    ("http://a%3F@127.0.0.1/", "TTTT", "TTTT"),  # f5e81ca9 TTTT, previous head TTTT
    ("http://a%23@10.0.0.1/", "----", "TTTT"),  # f5e81ca9 TTTT, previous head TTTT
    ("http:/\t/127.1/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http:/\n/0x7f.1/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http://\t0xa9fea9fe/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http:/\t/user@127.0.0.1/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http:/\t/metadata/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http:/%09/foo.localhost/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http:/\r\n/2130706433/", "----", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("127.0.0.1#x", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("x 127.0.0.1#x", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("10.0.0.1#", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("#10.0.0.1", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("[::1]#", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("localhost#", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("169.254.169.254%23", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("169.254.169.254#x", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("127.0.0.1#@evil.com", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("x#169.254.169.254", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("#[::1]", "TTTT", "TTTT"),  # f5e81ca9 ----, previous head ----
    ("http://127.0.0.1../", "----", "----"),  # f5e81ca9 ----, previous head TTTT
    ("http://localhost.../", "----", "----"),  # f5e81ca9 ----, previous head TTTT
    ("http://169.254.169.254.../", "----", "----"),  # f5e81ca9 ----, previous head TTTT
    ("http://[::1]./", "----", "----"),  # f5e81ca9 ----, previous head TTTT
    ("http://[::1]:80/", "TTTT", "TTTT"),  # f5e81ca9 TTTT, previous head TTTT
    ("http://127.0.0.1./", "----", "TTTT"),  # f5e81ca9 ----, previous head TTTT
    ("http://example.com../", "----", "----"),  # f5e81ca9 ----, previous head ----
    # D-388: the single-step secret-path row also runs on url_path, so these five
    # read TTT- (query, body and path; v4.4.0 flags none of them).
    ("../a/a/a/a/a/a/a/a.pem", "----", "TTT-"),  # D-388
    (
        "..//private/a/a/a/a/a/x.p12",
        "----",
        "TTT-",
    ),  # D-388
    (
        "../private/a/a/a/a/a/a/password",
        "----",
        "TTT-",
    ),  # D-388
    ("..%5ccerts/a.pem", "----", "TTT-"),  # D-388
    ("..%5cbackup\\secret", "----", "TTT-"),  # D-388
    ("../keyboard.pem.html", "----", "----"),  # f5e81ca9 ----, previous head ----
    ("../secret-santa.html", "----", "----"),  # f5e81ca9 ----, previous head ----
    ("../private-note.txt", "----", "----"),  # f5e81ca9 ----, previous head ----
    ("../certs/ca.crt", "----", "----"),  # f5e81ca9 ----, previous head ----
    ("../etc/passwd -- ", "TTTT", "----"),  # f5e81ca9 ----, previous head ----
    ("etc/passwd --", "TTTT", "----"),  # f5e81ca9 ----, previous head ----
    ("x/etc/passwd -- ", "TTTT", "----"),  # f5e81ca9 ----, previous head ----
    ("a.bak#", "TTT-", "----"),  # f5e81ca9 ----, previous head ----
    ("%252e%252e%252f2130706433", "TTTT", "----"),  # f5e81ca9 ----, previous head ----
    ("a/10.0.0.1?q", "----", "----"),  # f5e81ca9 ----, previous head ----
    (" 10.0.0.1?", "----", "----"),  # f5e81ca9 ----, previous head ----
    ("see the localhost? docs", "----", "----"),  # f5e81ca9 ----, previous head ----
    (
        "http://example.com/localhost?x",
        "----",
        "----",
    ),  # f5e81ca9 ----, previous head ----
]


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


def test_only_the_known_outside_causes_lose_a_v440_flag() -> None:
    for text, v440, expected in MATRIX_R2:
        lost = any(
            was == "T" and now != "T" for was, now in zip(v440, expected, strict=True)
        )
        assert lost is (text in KNOWN_OUTSIDE), text


@pytest.mark.asyncio
@pytest.mark.parametrize("text,v440,expected", MATRIX_R2)
async def test_round_2_verdict(
    default_manager: SusPatternsManager, text: str, v440: str, expected: str
) -> None:
    letters = []
    for context in CONTEXTS:
        result = await default_manager.detect(
            content=text, ip_address="203.0.113.9", context=context
        )
        letters.append("T" if result["is_threat"] else "-")
    assert "".join(letters) == expected
