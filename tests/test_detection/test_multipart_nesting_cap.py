import base64
import json
import subprocess
import sys
from collections.abc import Callable
from email.parser import Parser
from email.policy import compat32
from pathlib import Path

import pytest

from guard_core._utils import body_form_scan
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body, detect_penetration_attempt
from tests.conftest import MockGuardRequest

_CONTENT_TYPE = "multipart/form-data; boundary=B1"
_PAYLOAD = "<script>alert(1)</script>"
_REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _plain_child(child: int) -> str:
    return f"Content-Type: multipart/mixed; boundary=B{child}"


def _upper_child(child: int) -> str:
    return f'Content-Type: multipart/mixed; BOUNDARY="B{child}"'


def _folded_child(child: int) -> str:
    return f"Content-Type:\r\n multipart/mixed;\r\n\tboundary=B{child}"


def _rfc2231_child(child: int) -> str:
    return f'Content-Type: multipart/mixed; boundary*0="B{child}"'


def _nested_body(
    depth: int,
    leaf: str = _PAYLOAD,
    leaf_headers: str = "Content-Type: text/plain",
    child_header: Callable[[int], str] = _plain_child,
) -> str:
    body = f"--B{depth}\r\n{leaf_headers}\r\n\r\n{leaf}\r\n--B{depth}--\r\n"
    for level in range(depth - 1, 0, -1):
        body = f"--B{level}\r\n{child_header(level + 1)}\r\n\r\n{body}--B{level}--\r\n"
    return body


def _parser_leaves(body: str) -> list[tuple[object, list[tuple[str, str]]]]:
    message = Parser(policy=compat32).parsestr(
        f"Content-Type: {_CONTENT_TYPE}\r\nMIME-Version: 1.0\r\n\r\n{body}"
    )
    return [
        (part.get_payload(), part.items())
        for part in message.walk()
        if not part.is_multipart()
    ]


def _body_request(body: str) -> MockGuardRequest:
    raw = body.encode()
    headers = {"content-length": str(len(raw)), "content-type": _CONTENT_TYPE}
    return MockGuardRequest(body_content=raw, headers=headers)


async def _scan(body: str) -> tuple[bool, str, list[dict]]:
    return await _scan_multipart_body(
        body, _CONTENT_TYPE, set(), None, "127.0.0.1", "corr-1", "WARNING"
    )


@pytest.mark.parametrize("depth", [300, 400, 500, 800])
async def test_nested_multipart_below_the_cap_parses_into_the_same_parts(
    depth: int,
) -> None:
    body = _nested_body(depth)
    leaves = body_form_scan._multipart_leaf_parts(body, _CONTENT_TYPE)
    assert leaves is not None
    assert [(part.get_payload(), part.items()) for part in leaves] == (
        _parser_leaves(body)
    )


@pytest.mark.parametrize("depth", [1000, 5000])
async def test_nested_multipart_past_the_cap_is_walked_to_its_leaf(depth: int) -> None:
    body = _nested_body(depth)
    parts = body_form_scan._multipart_text_parts(body, _CONTENT_TYPE)
    assert parts is not None
    assert _PAYLOAD in {value for _key, _label, value in parts}
    detected, _, threats = await _scan(body)
    assert detected is True
    assert "xss" in {threat.get("category") for threat in threats}


async def test_depth_1000_body_answers_a_verdict_not_an_exception() -> None:
    result = await detect_penetration_attempt(
        _body_request(_nested_body(1000)), SecurityConfig()
    )
    assert result.is_threat is True
    assert "xss" in result.threat_categories


@pytest.mark.parametrize("child_header", [_upper_child, _folded_child, _rfc2231_child])
async def test_payload_past_the_cap_is_found_under_every_boundary_spelling(
    child_header: Callable[[int], str],
) -> None:
    detected, _, _ = await _scan(_nested_body(1000, child_header=child_header))
    assert detected is True


async def test_base64_leaf_past_the_cap_is_decoded_and_found() -> None:
    encoded = base64.b64encode(_PAYLOAD.encode()).decode()
    body = _nested_body(
        1000,
        leaf=encoded,
        leaf_headers="Content-Type: text/plain\r\nContent-Transfer-Encoding: base64",
    )
    assert _PAYLOAD not in body
    detected, _, threats = await _scan(body)
    assert detected is True
    assert "xss" in {threat.get("category") for threat in threats}


async def test_quoted_printable_leaf_past_the_cap_is_decoded_and_found() -> None:
    body = _nested_body(
        1000,
        leaf="=3Cscript=3Ealert(1)=3C/script=3E",
        leaf_headers=(
            "Content-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable"
        ),
    )
    detected, _, _ = await _scan(body)
    assert detected is True


async def test_nested_message_rfc822_past_the_cap_is_walked_not_text_scanned() -> None:
    body = _nested_body(1000, child_header=lambda child: "Content-Type: message/rfc822")
    assert body_form_scan._multipart_text_parts(body, _CONTENT_TYPE) is not None
    detected, _, _ = await _scan(body)
    assert detected is True


_PROBE_BUILDER = """
def build(depth):
    nl = "\\r\\n"
    leaf = "<script>alert(1)</script>"
    body = f"--B{depth}{nl}Content-Type: text/plain{nl}{nl}{leaf}{nl}--B{depth}--{nl}"
    for level in range(depth - 1, 0, -1):
        child = f"Content-Type: multipart/mixed; boundary=B{level + 1}"
        body = f"--B{level}{nl}{child}{nl}{nl}{body}--B{level}--{nl}"
    return body
"""

_SMALL_STACK_PROBE = (
    "import json, threading\n"
    "from guard_core._utils import body_form_scan\n" + _PROBE_BUILDER + "result = {}\n"
    "def run():\n"
    "    for depth in (300, 500, 800, 1000, 5000):\n"
    "        parts = body_form_scan._multipart_text_parts(\n"
    "            build(depth), 'multipart/form-data; boundary=B1')\n"
    "        result[str(depth)] = parts is None\n"
    "threading.stack_size(256 * 1024)\n"
    "worker = threading.Thread(target=run)\n"
    "worker.start()\n"
    "worker.join()\n"
    "print(json.dumps(result))\n"
)

_LOW_LIMIT_PROBE = (
    "import sys, json\n"
    "from guard_core._utils import body_form_scan\n"
    + _PROBE_BUILDER
    + "sys.setrecursionlimit(150)\n"
    "result = {}\n"
    "for depth in (300, 500, 800, 1000, 5000):\n"
    "    parts = body_form_scan._multipart_text_parts(\n"
    "        build(depth), 'multipart/form-data; boundary=B1')\n"
    "    result[str(depth)] = parts is None\n"
    "print(json.dumps(result))\n"
)


_SHALLOW_BOUNDARY_PROBE = (
    "import json, sys, threading\n"
    "from email.parser import Parser\n"
    "from email.policy import compat32\n"
    "from guard_core._utils import body_form_scan\n"
    + _PROBE_BUILDER
    + "CT = 'multipart/form-data; boundary=B1'\n"
    "def summary(leaves):\n"
    "    pairs = [[[k, str(v)] for k, v in p.items()] for p in leaves]\n"
    "    return [[pair, p.get_payload()] for pair, p in zip(pairs, leaves)]\n"
    "expected = {}\n"
    "for depth in (64, 65):\n"
    "    msg = Parser(policy=compat32).parsestr(\n"
    "        'Content-Type: ' + CT + '\\r\\nMIME-Version: 1.0\\r\\n\\r\\n'\n"
    "        + build(depth))\n"
    "    expected[depth] = summary([p for p in msg.walk() if not p.is_multipart()])\n"
    "result = {}\n"
    "def run():\n"
    "    for depth in (64, 65):\n"
    "        leaves = body_form_scan._multipart_leaf_parts(build(depth), CT)\n"
    "        same = leaves is not None and summary(leaves) == expected[depth]\n"
    "        result[str(depth)] = same\n"
    "if sys.argv[1] == 'thread':\n"
    "    threading.stack_size(256 * 1024)\n"
    "    worker = threading.Thread(target=run)\n"
    "    worker.start()\n"
    "    worker.join()\n"
    "else:\n"
    "    sys.setrecursionlimit(150)\n"
    "    run()\n"
    "print(json.dumps(result))\n"
)


def _run_boundary_probe(mode: str) -> dict[str, bool]:
    completed = subprocess.run(
        [sys.executable, "-c", _SHALLOW_BOUNDARY_PROBE, mode],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-400:]
    result: dict[str, bool] = json.loads(completed.stdout.strip().splitlines()[-1])
    return result


def test_depths_64_and_65_in_a_256_kib_thread_match_feedparser() -> None:
    assert _run_boundary_probe("thread") == {"64": True, "65": True}


def test_depths_64_and_65_under_a_recursion_limit_of_150_match_feedparser() -> None:
    assert _run_boundary_probe("limit") == {"64": True, "65": True}


def _run_probe(source: str) -> dict[str, bool]:
    completed = subprocess.run(
        [sys.executable, "-c", source],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-400:]
    result: dict[str, bool] = json.loads(completed.stdout.strip().splitlines()[-1])
    return result


# Every depth is walked part by part; none falls back to a text scan of the body.
_EXPECTED_FALLBACK = {
    "300": False,
    "500": False,
    "800": False,
    "1000": False,
    "5000": False,
}


def test_depths_300_to_5000_in_a_256_kib_thread_do_not_crash_the_interpreter() -> None:
    assert _run_probe(_SMALL_STACK_PROBE) == _EXPECTED_FALLBACK


def test_depths_300_to_5000_under_a_recursion_limit_of_150_do_not_raise() -> None:
    assert _run_probe(_LOW_LIMIT_PROBE) == _EXPECTED_FALLBACK
