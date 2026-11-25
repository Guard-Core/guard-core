"""Design C matrix: v4.4.0's verdict on every input first, then the verdict the
invariant asks for, in query, body, path and header.

Each row is (input, v4.4.0 verdict, expected verdict) with one letter per context in
CONTEXTS order: T flagged, - clean. The v4.4.0 column was recorded on tag v4.4.0 with
the probe in the WP861 folder; a row whose v4.4.0 verdict flags a context must keep
flagging it (test_no_v440_flag_is_removed).
"""

from collections.abc import Iterator

import pytest

from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header")

MATRIX: list[tuple[str, str, str]] = [
    ("http://localhost/admin", "TTTT", "TTTT"),
    ("http://localhost:8080/", "TTTT", "TTTT"),
    ("http://metadata.goog/computeMetadata/v1/", "TTTT", "TTTT"),
    ("http://metadata.google.internal/computeMetadata/v1/", "TTTT", "TTTT"),
    ("http://[::]/", "TTTT", "TTTT"),
    ("http://[::5]/", "TTTT", "TTTT"),
    ("http://[::1]/", "TTTT", "TTTT"),
    ("My server is 10.0.0.1", "TTTT", "TTTT"),
    ("see [::1] in the docs", "TTTT", "TTTT"),
    ("curl 169.254.169.254/latest/meta-data/", "TTTT", "TTTT"),
    ("wget http://169.254.169.254/latest", "TTTT", "TTTT"),
    ("http:/169.254.169.254/latest", "TTTT", "TTTT"),
    ("HTTP://169.254.169.254/", "TTTT", "TTTT"),
    ("http://127.0.0.1/", "TTTT", "TTTT"),
    ("http://0.0.0.0/", "TTTT", "TTTT"),
    ("http://192.168.1.1/x", "TTTT", "TTTT"),
    ("http://172.16.0.1/latest", "TTTT", "TTTT"),
    ("http://10.1.2.3:8080?x=1", "TTTT", "TTTT"),
    ("http://100.100.100.200/latest", "TTTT", "TTTT"),
    ("http://user@169.254.169.254/latest", "TTTT", "TTTT"),
    ("//user@172.16.0.1/latest", "----", "TTTT"),
    ("http://[::ffff:127.0.0.1]/", "TTTT", "TTTT"),
    ("http://[fe80::1]/", "----", "TTTT"),
    ("?url=169.254.169.254/latest/meta-data/", "----", "----"),
    ("10.0.0.1:8080", "TTTT", "TTTT"),
    ("http://2852039166/", "TTTT", "TTTT"),
    ("http://0xA9FEA9FE/", "TTTT", "TTTT"),
    ("http://0251.0376.0251.0376/", "TTTT", "TTTT"),
    ("http://169.254.43518/", "TTTT", "TTTT"),
    ("http://0/", "TTTT", "TTTT"),
    ("http://metadata/x", "TTTT", "TTTT"),
    ("http://localhost./x", "TTTT", "TTTT"),
    ("http://foo.localhost/", "----", "TTTT"),
    ("http:\\\\169.254.169.254\\latest", "----", "TTTT"),
    ("http:169.254.169.254/latest", "----", "TTTT"),
    ("My server is 10.0.0.1.", "----", "TTTT"),
    ("Ping 192.168.1.10. Then retry", "----", "TTTT"),
    ("http://[fe80::1%25eth0]/", "----", "TTTT"),
    ("http://[fe80::1%eth0]/", "----", "TTTT"),
    ("http://[::ffff:a9fe:a9fe]/", "----", "TTTT"),
    ("http://[::a9fe:a9fe]/", "----", "TTTT"),
    ("http://[64:ff9b::a9fe:a9fe]/", "----", "TTTT"),
    ("http://[fec0::1]/", "----", "TTTT"),
    ("[fec0::1]", "----", "TTTT"),
    ("http://[fd00:ec2::254]/", "----", "TTTT"),
    ("http://169.254.170.2/", "TTTT", "TTTT"),
    ("http://169。254。169。254/", "----", "TTTT"),
    ("http://１６９.254.169.254/", "TTTT", "TTTT"),
    ("http:/\t/169.254.169.254/", "TTTT", "TTTT"),
    ('{"u":"\\/\\/169.254.169.254?x"}', "----", "TTTT"),
    ('{"u":"http:\\/\\/user@169.254.169.254\\/latest"}', "----", "TTTT"),
    ("http%3A%2F%2F169.254.169.254/latest", "TTTT", "TTTT"),
    ("gopher://169.254.169.254:80/", "TTTT", "TTTT"),
    ("http://100.64.0.1/", "----", "TTTT"),
    ("http://192.0.0.8/", "----", "TTTT"),
    ("http://[::5]:8080/", "TTTT", "TTTT"),
    ("http://user:pa[ss@169.254.169.254/", "TTTT", "TTTT"),
    ("http://[fe80::1%25]/", "----", "----"),
    ("http://[2001:db8::1%eth0]/", "----", "----"),
    ("http://[fe80::1%]/", "----", "----"),
    ("http://[2001:db8::1]/", "----", "----"),
    ("http://8.8.8.8/", "----", "----"),
    ("http://8.8.8.8./", "----", "----"),
    ("http://example.com./", "----", "----"),
    # D-353 (row 6.1222): a known false positive kept as v4.4.0 has it; clearing the
    # protocol-relative URL would remove a v4.4.0 detection (D-31).
    ("//example.com./latest", "TTTT", "TTTT"),
    ("//example.com/latest", "TTTT", "TTTT"),
    # Row 6.1101: the trailing-dot spelling of a metadata address.
    ("http://169.254.169.254./latest", "----", "TTTT"),
    ("http://169.254.169.254.example.com/", "----", "----"),
    ("http://example.com/", "----", "----"),
    ("\\/\\/user@example.com", "----", "----"),
    ('{"u":"http:\\/\\/user@example.com\\/x"}', "----", "----"),
    ("version 1.2.3.4 released", "----", "----"),
    ("http://[::ffff:8.8.8.8]/", "----", "----"),
    ("see [ab] now", "----", "----"),
    ("http://data.example/a", "----", "----"),
    ("plain text about localhost-ish things", "----", "----"),
    ("http://user@example.com@evil/", "TTTT", "TTTT"),
    ("http://2001:db8::1/", "----", "----"),
    ("../ssl/private/server.crt", "----", "TTT-"),
    ("../secrets/tls.crt", "----", "TTT-"),
    ("..\\private\\server.crt", "----", "TTT-"),
    ("../private/a/b/c/d/s.crt", "----", "TTT-"),
    ("../private/server.crt.bak", "TTT-", "TTT-"),
    ("..%2fstyles.css", "TTTT", "TTTT"),
    ("../styles.css", "----", "----"),
    ("../certs/ca.crt", "----", "----"),
    ("../ssl/server.crt", "----", "----"),
    ("../etc/nginx/ssl/example.com.crt", "----", "----"),
    ("../ssl/ca-chain.cer", "----", "----"),
    ("../a/server.cer", "----", "----"),
    ("../private/server.crt", "----", "TTT-"),
    ("../keys/client.cer", "----", "TTT-"),
    ("169.254.169.254/latest/meta-data/", "TTTT", "TTTT"),
    ("see 100.64.0.1 now", "----", "TTTT"),
    ("http%253A%252F%252F169.254.169.254/latest", "TTTT", "TTTT"),
    ("http://[::ffff:169.254.169.254]/", "----", "TTTT"),
    ("http://[::ffff:8.8.8.8]:80/", "----", "----"),
    ("http://1.2.3.4/", "----", "----"),
    ("http://999.1.1.1/", "----", "----"),
    ('{"url":"http://10.0.0.1"}', "----", "TTTT"),
    ("ftp://192.168.0.5/x", "TTTT", "TTTT"),
    ("ws://127.0.0.1:9000/", "TTTT", "TTTT"),
    ("https://metadata.google.internal./x", "----", "TTTT"),
    ("http://LOCALHOST/", "TTTT", "TTTT"),
    ("x//10.0.0.1/y", "TTTT", "TTTT"),
    ("a/10.0.0.1?q", "----", "----"),
    ("http://foo.localhost.evil.com/", "----", "----"),
    ("../backup/server.cer", "----", "TTT-"),
    ("../keys/a/b/s.crt", "----", "TTT-"),
    ("../private/readme.txt", "--T-", "--T-"),
    ("../x/secret.yml", "--T-", "TTT-"),
    ("../a/b/c/d/e/server.key", "----", "TTT-"),
    ("../.env", "TTT-", "TTT-"),
    ("..\\secrets\\tls.cer", "----", "TTT-"),
    ("http:\\/\\/169.254.169.254\\/a", "----", "TTTT"),
    ('{"u":"http:\\/\\/169.254.169.254\\/a"}', "----", "TTTT"),
    ("//169.254.169.254\\/a", "TTTT", "TTTT"),
    # Round 4: the hex part grammar (6.1258). v4.4.0 never matched these
    # authorities (its part grammar stops at the first non hex digit), so they
    # stay clean; the forms that raised on the previous tree are pinned
    # exception free by the judge tests.
    ("http://0xg/", "----", "----"),
    ("http://0x_7f000001/", "----", "----"),
    ("http://0x+1/", "----", "----"),
    ("http://0x+7f.0.0.1/", "----", "----"),
    ("http://0x+7f000001/", "----", "----"),
    ("http://0x7f.0x0.0x0.0x1g/", "----", "----"),
    ("http://0x7f_000001/", "----", "----"),
    ("http://0x٧f000001/", "----", "----"),
    ("http://0x7f.0x0.0x0.0x_1/", "----", "----"),
    ("http://0x-1/", "----", "----"),
    ("http://0x-7f000001/", "----", "----"),
    ("http://0x" + "f" * 50000 + "/", "----", "----"),
    ("http://0x7f000001/", "TTTT", "TTTT"),
    ("http://0x7f.0x0.0x0.0x1/", "TTTT", "TTTT"),
    ("http://0X7F000001/", "TTTT", "TTTT"),
    ("http://0x７f000001/", "TTTT", "TTTT"),
    ("http://0x7F.0X0.0.1/", "TTTT", "TTTT"),
    ("http://0x00007f000001/", "TTTT", "TTTT"),
    ("http://0x" + "0" * 50000 + "7f000001/", "TTTT", "TTTT"),
    # Round 4: the RFC 6052 readings inside 64:ff9b:1::/48 (6.1261). A reading is
    # kept only with a zero u octet and zero suffix bits, and a NAT64 reading in
    # 0.0.0.0/8 is no destination. IPv4 mapped keeps 0/8 flagged.
    ("http://[64:ff9b:1::808:808]/", "----", "----"),
    ("http://[64:ff9b:1:808:8:800::]/", "----", "----"),
    ("http://[64:ff9b:1:a00::808:808]/", "----", "----"),
    ("http://[64:ff9b:1::100:0]/", "----", "----"),
    ("http://[64:ff9b:1::7f00:1]/", "----", "TTTT"),
    ("http://[64:ff9b:1:7f00:0:100::]/", "----", "TTTT"),
    ("http://[64:ff9b:1:a9fe:a9:fe00::]/", "----", "TTTT"),
    ("http://[::ffff:0.0.0.0]/", "----", "TTTT"),
]


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    """A manager built the way an app builds it (default SecurityConfig, with the
    decoded views), not the bare module singleton."""
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


async def _verdict(manager: SusPatternsManager, text: str) -> str:
    letters = []
    for context in CONTEXTS:
        result = await manager.detect(
            content=text, ip_address="203.0.113.9", context=context
        )
        letters.append("T" if result["is_threat"] else "-")
    return "".join(letters)


def test_no_v440_flag_is_removed() -> None:
    for text, v440, expected in MATRIX:
        for was, now in zip(v440, expected, strict=True):
            assert was != "T" or now == "T", text


@pytest.mark.asyncio
@pytest.mark.parametrize("text,v440,expected", MATRIX)
async def test_matrix_verdict(
    default_manager: SusPatternsManager, text: str, v440: str, expected: str
) -> None:
    assert await _verdict(default_manager, text) == expected
