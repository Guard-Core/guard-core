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
    "authority,hosts",
    [
        ("example.com", ("example.com",)),
        ("user:pw@example.com:8080", ("example.com",)),
        ("user@@example.com", ("example.com",)),
        ("example.com.:80", ("example.com",)),
        ("example.com..", ("example.com.",)),
        ("[fe80::1%25eth0]:80", ("[fe80::1%eth0]",)),
        ("[unterminated", ("",)),
        ("%31%36%39.254.169.254", ("169.254.169.254",)),
        ("169\u3002254\uff0e169\uff61254", ("169.254.169.254",)),
        ("\uff11\uff16\uff19.254.169.254", ("169.254.169.254",)),
        ("a%3F@[::1]", ("[::1]",)),
        ("#10.0.0.1#", ("10.0.0.1",)),
        ("example.com%2f@evil", ("evil",)),
        ("127.0.0.1%3fx", ("127.0.0.1",)),
        ("host:", ("host",)),
        ("host:abc", ("host:abc",)),
        ("\t0xa9fea9fe", ("0xa9fea9fe", "")),
        ("127.0\n.0.1", ("127.0.0.1", "127.0")),
    ],
)
def test_authority_hosts(authority: str, hosts: tuple[str, ...]) -> None:
    assert url_host.hosts_of_authority(authority) == hosts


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
        ("../a/b/c/d/e/secret", True),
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
    real_tokenize = url_host.hosts_of_authority
    real_tail = path_secret._PATH_TAIL_RE

    def counting_tokenize(authority: str) -> tuple[str, ...]:
        seen[0] += len(authority)
        return real_tokenize(authority)

    class CountingTail:
        def match(self, string: str, pos: int, endpos: int) -> re.Match[str] | None:
            found = real_tail.match(string, pos, endpos)
            seen[0] += len(found.group()) if found else 0
            return found

    monkeypatch.setattr(url_host, "hosts_of_authority", counting_tokenize)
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


def _aliases_of_match_string(tree: ast.AST) -> set[str]:
    return {
        target.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Attribute)
        and node.value.attr == "string"
        for target in node.targets
        if isinstance(target, ast.Name)
    }


def _unbounded_string_uses(tree: ast.AST) -> list[int]:
    """Lines where ``<match>.string``, or a name assigned from it, is sliced from the
    start or to the end, or searched without a position and an end."""
    aliases = _aliases_of_match_string(tree)

    def is_match_string(node: ast.AST) -> bool:
        return (isinstance(node, ast.Attribute) and node.attr == "string") or (
            isinstance(node, ast.Name) and node.id in aliases
        )

    bad: list[int] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and is_match_string(node.value):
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
            in {"search", "match", "finditer", "findall", "fullmatch", "rfind", "find"}
            and any(is_match_string(arg) for arg in node.args)
            and len(node.args) < 3
        ):
            bad.append(node.lineno)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in {"rfind", "find", "index", "rindex", "count"}
            and is_match_string(node.func.value)
            and len(node.args) < 3
        ):
            bad.append(node.lineno)
    return bad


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


def test_the_guard_sees_through_an_alias_of_match_string() -> None:
    sliced = ast.parse(
        "def v(m):\n    text = m.string\n    return text[: m.start() + 1]\n"
    )
    assert _unbounded_string_uses(sliced) == [3]
    searched = ast.parse("def v(m):\n    text = m.string\n    return RE.search(text)\n")
    assert _unbounded_string_uses(searched) == [3]
    found = ast.parse("def v(m):\n    return m.string.rfind('/')\n")
    assert _unbounded_string_uses(found) == [2]
    bounded = ast.parse(
        "def v(m):\n    text = m.string\n    return RE.match(text, 1, 9), text[1:9]\n"
    )
    assert _unbounded_string_uses(bounded) == []


@pytest.mark.parametrize(
    "text,start,host,end",
    [
        ("http://user@127.0.0.1/x", 7, "127.0.0.1", 21),
        ("//a%3F@[::1]:80/", 2, "[::1]", 15),
        ("http://", 7, "", 7),
        ("x//\t127.1/", 3, "", 3),
    ],
)
def test_tokenize_host_reads_the_authority_at_a_position(
    text: str, start: int, host: str, end: int
) -> None:
    assert url_host.tokenize_host(text, start) == (host, end)


@pytest.mark.parametrize(
    "path,flagged",
    [
        ("..%5cprivate%5cs.crt", True),
        ("..%5ccerts%5cs.crt", False),
        ("..%5CPrivate%5Cs.CRT", True),
        ("..%2fprivate%2fs.crt", True),
    ],
)
def test_encoded_steps_and_separators_are_read_as_a_path(
    path: str, flagged: bool
) -> None:
    finder = re.compile(path_secret.SECRET_PATH_FINDER_RE, re.IGNORECASE)
    verdicts = [
        path_secret.secret_path_candidate_is_sensitive(found)
        for found in finder.finditer(path)
    ]
    forward = re.compile(path_secret.ENCODED_BACKSLASH_STEP_FINDER_RE, re.IGNORECASE)
    verdicts += [
        path_secret.encoded_backslash_step_is_sensitive(found)
        for found in forward.finditer(path)
    ]
    assert any(verdicts) is flagged
