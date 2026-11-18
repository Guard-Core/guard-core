"""Unit pins for the URL host tokenizer, the host judge, the path-segment classifier
and the mechanical guards of the design C mechanism."""

import ast
import ipaddress
import random
import re
from pathlib import Path

import pytest

from guard_core.sync.handlers import _suspatterns_path_secret as path_secret
from guard_core.sync.handlers import _suspatterns_url_host as url_host

HANDLERS = Path(url_host.__file__).parent


@pytest.mark.parametrize(
    "text,host",
    [
        ("http://example.com/x", "example.com"),
        ("http://user:pw@example.com:8080/x", "example.com"),
        ("http://user@@example.com/", "example.com"),
        ("http://example.com.:80/", "example.com"),
        ("http://[fe80::1%25eth0]:80/x", "[fe80::1%eth0]"),
        ("http://[unterminated/x", ""),
        ("http://%31%36%39.254.169.254/", "169.254.169.254"),
        ("http://169。254．169｡254/", "169.254.169.254"),
        ("http://１６９.254.169.254/", "169.254.169.254"),
        ("http://\t169.254.169.254/", "169.254.169.254"),
        ("http://example.com%2f@evil/", "example.com"),
        ("http://host:/x", "host"),
        ("http://host:abc/x", "host:abc"),
    ],
)
def test_tokenizer_branches(text: str, host: str) -> None:
    separator = text.index("//") + 2 if "//" in text else text.index(":") + 1
    assert url_host.tokenize_host(text, separator)[0] == host


def test_tokenizer_reads_a_bounded_window() -> None:
    text = "a" * 100_000
    host, end = url_host.tokenize_host(text, 0)
    assert end == url_host._MAX_AUTHORITY
    assert len(host) == url_host._MAX_AUTHORITY


@pytest.mark.parametrize(
    "host,internal",
    [
        ("127.0.0.1", True),
        ("127.255.255.255", True),
        ("0.0.0.0", True),
        ("0.1.2.3", True),
        ("10.9.9.9", True),
        ("100.64.0.1", True),
        ("100.127.255.255", True),
        ("100.128.0.1", False),
        ("172.16.0.1", True),
        ("172.31.255.255", True),
        ("172.32.0.1", False),
        ("192.0.0.8", True),
        ("192.0.1.1", False),
        ("192.168.1.1", True),
        ("169.254.169.254", True),
        ("169.254.170.2", True),
        ("100.100.100.200", True),
        ("8.8.8.8", False),
        ("2852039166", True),
        ("0xA9FEA9FE", True),
        ("0251.0376.0251.0376", True),
        ("169.254.43518", True),
        ("0", True),
        ("80", False),
        ("localhost", True),
        ("LocalHost", True),
        ("foo.localhost", True),
        ("localhost.evil.com", False),
        ("metadata", True),
        ("metadata.goog", True),
        ("metadata.google.internal", True),
        ("example.com", False),
        ("[::1]", True),
        ("[::]", True),
        ("[::5]", True),
        ("[fe80::1]", True),
        ("[fe80::1%25eth0]", True),
        ("[fe80::1%eth0]", True),
        ("[fe80::1%25]", False),
        ("[fe80::1%]", False),
        ("[2001:db8::1%eth0]", False),
        ("[fc00::1]", True),
        ("[fd00:ec2::254]", True),
        ("[fec0::1]", True),
        ("[::ffff:127.0.0.1]", True),
        ("[::ffff:a9fe:a9fe]", True),
        ("[::ffff:8.8.8.8]", False),
        ("[::a9fe:a9fe]", True),
        ("[64:ff9b::a9fe:a9fe]", True),
        ("[2001:db8::1]", False),
        ("[ab]", False),
        ("[127.0.0.1]", False),
        ("[64:ff9b::808:808]", False),
        ("[not an address]", False),
    ],
)
def test_judge_table(host: str, internal: bool) -> None:
    assert url_host.host_is_internal(host) is internal


def _stdlib_internal_ipv4(address: ipaddress.IPv4Address) -> bool:
    return any(
        address in ipaddress.ip_network(c) for c in url_host._INTERNAL_IPV4_NETWORKS
    )


def test_judge_agrees_with_ipaddress_on_generated_forms() -> None:
    rng = random.Random(861)
    for _ in range(2000):
        address = ipaddress.IPv4Address(rng.getrandbits(32))
        expected = _stdlib_internal_ipv4(address)
        for form in (
            str(address),
            str(int(address)) if int(address) >= 1 << 24 else str(address),
            hex(int(address)),
            f"[::ffff:{address}]",
            f"[::ffff:{int(address) >> 16:x}:{int(address) & 0xFFFF:x}]",
            f"[::{int(address) >> 16:x}:{int(address) & 0xFFFF:x}]",
        ):
            assert url_host.host_is_internal(form) is expected, form
    for _ in range(2000):
        v6 = ipaddress.IPv6Address(rng.getrandbits(128))
        loopback_or_local = any(
            v6 in ipaddress.ip_network(c) for c in url_host._INTERNAL_IPV6_NETWORKS
        )
        low = ipaddress.IPv4Address(int(v6) & 0xFFFFFFFF)
        embedded = (
            v6 in ipaddress.ip_network("::/96")
            or v6 in ipaddress.ip_network("64:ff9b::/96")
        ) and _stdlib_internal_ipv4(low)
        mapped = v6.ipv4_mapped is not None and _stdlib_internal_ipv4(v6.ipv4_mapped)
        expected = loopback_or_local or embedded or mapped
        assert url_host.host_is_internal(f"[{v6}]") is expected, v6


@pytest.mark.parametrize(
    "path,flagged",
    [
        ("../secret", True),
        ("../a/b/c/d/secret.yml", True),
        ("../a/b/c/d/e/secret", False),
        ("../server.key", True),
        ("..\\id_rsa", True),
        ("../.env", True),
        ("../.pem", False),
        ("../certs/ca.crt", False),
        ("../ssl/server.crt", False),
        ("../private/server.crt", True),
        ("../ssl/private/a/b/c/d/e/f/g/s.crt", True),
        ("../backup/s.cer", True),
        ("../keystore/s.crt", True),
        ("../keys/s.crt", True),
        ("../credentials/s.crt", True),
        ("../private/s.crt.bak", True),
        ("../Private/S.CRT", True),
        ("../secrets/", False),
    ],
)
def test_path_segment_classifier(path: str, flagged: bool) -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    verdicts = [
        path_secret.secret_path_candidate_is_sensitive(found)
        for found in finder.finditer(path)
    ]
    assert any(verdicts) is flagged


def _scanned_characters(monkeypatch: pytest.MonkeyPatch, body: str) -> int:
    seen = [0]
    real_tokenize = url_host.tokenize_host
    real_tail = path_secret._PATH_TAIL_RE

    def counting_tokenize(text: str, start: int) -> tuple[str, int]:
        host, end = real_tokenize(text, start)
        seen[0] += end - start
        return host, end

    class CountingTail:
        def match(self, string: str, pos: int, endpos: int) -> re.Match[str] | None:
            found = real_tail.match(string, pos, endpos)
            seen[0] += len(found.group()) if found else 0
            return found

    monkeypatch.setattr(url_host, "tokenize_host", counting_tokenize)
    monkeypatch.setattr(path_secret, "_PATH_TAIL_RE", CountingTail())
    for finder, check in (
        (url_host.URL_HOST_FINDER_RE, url_host.candidate_is_an_internal_url_host),
        (
            path_secret.SECRET_PATH_FINDER_RE,
            path_secret.secret_path_candidate_is_sensitive,
        ),
    ):
        for found in re.compile(finder, re.IGNORECASE).finditer(body):
            check(found)
    return seen[0]


@pytest.mark.parametrize(
    "unit",
    [
        "// ",
        "http: ",
        "../x/secret/",
        "../a/",
        " 10.0.0.1?",
        " [::ffff:8.8.8.8]",
        "//a",
    ],
)
def test_validators_grow_at_most_linearly(
    monkeypatch: pytest.MonkeyPatch, unit: str
) -> None:
    small = _scanned_characters(monkeypatch, unit * 2000)
    large = _scanned_characters(monkeypatch, unit * 8000)
    assert large <= 4.25 * small


def _unbounded_string_uses(tree: ast.AST) -> list[int]:
    """Lines where ``<match>.string`` is sliced from the start or searched whole."""
    bad: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and _is_match_string(node.value):
            window = node.slice
            if (
                not isinstance(window, ast.Slice)
                or window.lower is None
                or window.upper is None
            ):
                bad.append(node.lineno)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr
            in {"search", "match", "finditer", "findall", "fullmatch"}
            and any(_is_match_string(arg) for arg in node.args)
            and len(node.args) < 3
        ):
            bad.append(node.lineno)
    return bad


def _is_match_string(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "string"


@pytest.mark.parametrize(
    "module",
    [url_host, path_secret],
    ids=["url_host", "path_secret"],
)
def test_no_validator_slices_or_searches_match_string_unbounded(module: object) -> None:
    source = Path(module.__file__).read_text()  # type: ignore[attr-defined]
    assert _unbounded_string_uses(ast.parse(source)) == []


def test_the_guard_refuses_the_6_1232_shape() -> None:
    quadratic = ast.parse(
        "def v(m):\n    return m.string[: m.start() + 1].endswith('x')\n"
    )
    assert _unbounded_string_uses(quadratic) == [2]
    whole = ast.parse("def v(m):\n    return RE.search(m.string)\n")
    assert _unbounded_string_uses(whole) == [2]
    bounded = ast.parse(
        "def v(m):\n    return RE.match(m.string, 1, 9), m.string[1:9]\n"
    )
    assert _unbounded_string_uses(bounded) == []


def test_finder_rows_are_unique_sources() -> None:
    sources = [
        url_host.URL_HOST_FINDER_RE,
        url_host.URL_HOST_BACKSLASH_FINDER_RE,
        path_secret.SECRET_PATH_FINDER_RE,
    ]
    assert len(set(sources)) == 3
    for source in sources:
        re.compile(source, re.IGNORECASE)


def test_the_path_finder_skips_a_path_without_a_sensitive_name() -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    assert finder.search("../private/" * 100) is None
    assert finder.search("../private/readme.txt") is None
    assert finder.search("../private/s.crt") is not None


@pytest.mark.parametrize(
    "text,flagged",
    [
        ("a//0 b", False),
        ("a//2852039166/x", False),
        ("a%2f%2f0x7f.1/", False),
        ("a//127.0.0.1/x", True),
        ("http://0/", True),
        ("x:\\/\\/0/", True),
        ("ftp:2852039166/", True),
    ],
)
def test_numeric_forms_other_than_a_dotted_quad_need_a_scheme(
    text: str, flagged: bool
) -> None:
    finder = re.compile(url_host.URL_HOST_FINDER_RE, re.IGNORECASE)
    verdicts = [
        url_host.candidate_is_an_internal_url_host(found)
        for found in finder.finditer(text)
    ]
    assert any(verdicts) is flagged


def test_generated_tables_follow_the_pattern_table() -> None:
    """A pattern edit re-keys the generated tables; the generator owns the keys, so
    every built-in row has its key and no key outlives its row."""
    from guard_core._builtin_import_rows import IMPORT_COMPILED_ROWS
    from guard_core.sync.handlers._suspatterns_literal_table import (
        BUILTIN_REQUIRED_LITERALS,
    )
    from guard_core.sync.handlers._suspatterns_literals import source_digest
    from guard_core.sync.handlers._suspatterns_pattern_table import _PATTERN_DEFINITIONS

    sources = {source for source, _contexts, _category in _PATTERN_DEFINITIONS}
    assert set(BUILTIN_REQUIRED_LITERALS) == {source_digest(s) for s in sources}
    assert set(IMPORT_COMPILED_ROWS) <= sources
    assert sum(map(len, IMPORT_COMPILED_ROWS)) <= 4500
    assert {
        url_host.URL_HOST_FINDER_RE,
        url_host.URL_HOST_BACKSLASH_FINDER_RE,
        path_secret.SECRET_PATH_FINDER_RE,
    } <= sources


@pytest.mark.parametrize(
    "text",
    [
        "http:\\/\\/169.254.169.254\\/a",
        '{"u":"http:\\/\\/169.254.169.254\\/a"}',
        '{"u": "http://169.254.169.254/a"}',
    ],
)
def test_a_backslash_escaped_slash_after_the_host_is_a_host_boundary(
    text: str,
) -> None:
    finder = re.compile(url_host.URL_HOST_FINDER_RE, re.IGNORECASE)
    assert any(
        url_host.candidate_is_an_internal_url_host(found)
        for found in finder.finditer(text)
    )
