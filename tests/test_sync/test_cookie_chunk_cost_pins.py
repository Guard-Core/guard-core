"""Cost pin of cookie chunk detection: the header scan with the rejoined Cookie values
counts at or below the header scan without them (tests/cookie_pair_reference.py, the
code of 4ac7275d) in opcodes and in C calls, on the same request.

Each side of each cell is counted in a fresh interpreter (tests/cookie_cost_child.py:
no coverage, no tracer but the counter), the cell rebuilt there from the header text.
"""

import itertools
import json
import os
import random
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest

from guard_core.sync._utils import body_content_scan

_CHILD = Path(__file__).with_name("cookie_cost_child.py")
_ROOT = next(p for p in _CHILD.parents if p.name == "tests").parent
_REFERENCE = f"{__name__.rpartition('.')[0]}.cookie_pair_reference"
_PACKAGE = body_content_scan.__name__.removesuffix("._utils.body_content_scan")


def _cookie(count: int, size: int) -> str:
    return "; ".join(f"c{i}={'a' * size}" for i in range(count))


def _count(side: str, cookie: str, char_cap: int) -> dict[str, object]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("COV_CORE", "COVERAGE"))
    }
    env.update(
        PYTHONHASHSEED="0",
        PYTHONDONTWRITEBYTECODE="1",
        PYTHONPATH=os.pathsep.join(p for p in sys.path if p),
    )
    out = subprocess.run(
        [
            sys.executable,
            "-B",
            str(_CHILD),
            _PACKAGE,
            _REFERENCE,
            side,
            cookie,
            str(char_cap),
        ],
        capture_output=True,
        text=True,
        env=env,
        cwd=_ROOT,
        check=True,
    )
    report = cast(dict[str, object], json.loads(out.stdout.splitlines()[-1]))
    assert report["coverage"] is False
    assert report["trace"] is False
    assert report["profile"] is False
    assert not report.get("monitoring")
    return report


_CELLS: dict[str, tuple[str, int]] = {
    f"{n}p-{size}": (_cookie(n, size), 0)
    for n in (0, 1, 2, 5, 20)
    for size in (8, 64, 512)
}
_CELLS["attack-in-one-pair"] = (
    _cookie(2, 64) + "; c9=<script>alert(1)</script>; c10=" + "a" * 64,
    0,
)
_CELLS["3p-reverse-names"] = (
    "part3=" + "c" * 8 + "; part2=" + "b" * 8 + "; part1=" + "a" * 8,
    0,
)
for _n in (5, 20):
    for _size in (8, 64):
        _CELLS[f"{_n}p-{_size}-reversed-names"] = (
            "; ".join(f"part{_n - i}={chr(97 + i) * _size}" for i in range(_n)),
            0,
        )
_CELLS["600p-pads"] = (_cookie(600, 8), 0)
_CELLS["600p-pads-reversed-names"] = (
    "; ".join(f"part{600 - i}={chr(97 + i % 26) * 8}" for i in range(600)),
    0,
)
for _n in (2, 5, 20):
    # unrelated names (no trailing index) in descending order: no family, no second scan
    _CELLS[f"{_n}p-unrelated-names-descending"] = (
        "; ".join(f"{chr(122 - i)}k={chr(97 + i) * 8}" for i in range(_n)),
        0,
    )
_JWT = "eyJhbGciOiJIUzI1NiJ9." + "e" * 200 + "." + "s" * 170 + "xyz"
_CELLS["browser-5-cookies"] = (
    f"sessionid={'a1b2' * 8}; _ga=GA1.2.1234567890.1700000000000; theme=darkmode; "
    f"csrftoken={'f0e1d2c3' * 8}; token={_JWT}",
    0,
)
_CELLS["browser-analytics-families"] = (
    "_ga=GA1.2.1234567890.1700000000; "
    "_ga_ABCDE12345=GS1.1.1700000000.1.0.1700000001.0.0.0; "
    "_ga_FGHIJ67890=GS1.1.1700000000.1.0.1700000001.0.0.0; "
    "_hjSession_3456789=eyJpZCI6IjEyMyJ9; "
    "_hjSessionUser_3456789=eyJpZCI6IjQ1NiJ9; "
    "AWSALB=abcdefghij0123456789; AWSALBCORS=abcdefghij0123456789",
    0,
)
_CELLS["20p-512-lowest-char-cap"] = (_cookie(20, 512), 1024)


@pytest.mark.parametrize("cell", sorted(_CELLS))
def test_the_header_scan_with_rejoined_cookies_costs_at_most_the_pair_scan(
    cell: str,
) -> None:
    cookie, char_cap = _CELLS[cell]
    ours = _count("head", cookie, char_cap)
    base = _count("ref", cookie, char_cap)

    assert ours["hit"] == base["hit"]
    assert min(cast(list[int], ours["ops"])) <= min(cast(list[int], base["ops"])), cell
    assert min(cast(list[int], ours["ccalls"])) <= min(cast(list[int], base["ccalls"]))


_ATTACK = "evil=<script>alert(1)</script>"


def _two_member_families(count: int, attack: bool) -> str:
    pairs = [f"s{k}_2={'b' * 8}; s{k}_1={'a' * 8}" for k in range(count)]
    return "; ".join(pairs + ([_ATTACK] if attack else []))


_TWO_MEMBER_JOIN = "a" * 8 + "b" * 8
# cookie, family joins scanned, the text of one join
_FAMILY_CELLS: dict[str, tuple[str, int, str]] = {
    f"2p-{size}-reversed-names": (
        f"part2={'b' * size}; part1={'a' * size}",
        1,
        "a" * size + "b" * size,
    )
    for size in (8, 64)
} | {
    "20-member-family-in-reverse": (
        "; ".join(f"part{20 - i}={chr(97 + i) * 8}" for i in range(20)),
        1,
        "".join(chr(97 + i) * 8 for i in range(20)),
    ),
}
for _count_of_families in (1, 10, 100, 255):
    # 255 families put the last joins past the value cap, into the header remainder
    for _attack in (False, True):
        _FAMILY_CELLS[
            f"{_count_of_families}-families-out-of-order"
            + ("-and-attack" if _attack else "")
        ] = (
            _two_member_families(_count_of_families, _attack),
            _count_of_families,
            _TWO_MEMBER_JOIN,
        )
_SHUFFLED = list(range(255))
random.Random(255).shuffle(_SHUFFLED)
_FAMILY_CELLS["one-255-member-family-shuffled"] = (
    "; ".join(f"part{i}={chr(97 + i % 26) * 8}" for i in _SHUFFLED),
    1,
    "".join(chr(97 + i % 26) * 8 for i in range(255)),
)


def _families_filling(header_size: int, members: int) -> str:
    # `members`-member reversed families until the header is `header_size` long
    pairs: list[str] = []
    length = 0
    for k in itertools.count():
        family = [f"f{k}_{i}={'a' * 8}" for i in range(members, 0, -1)]
        length += sum(len(pair) + 2 for pair in family)
        if length > header_size:
            break
        pairs += family
    return "; ".join(pairs)


# the largest Cookie header an adapter's server takes: 64 KiB in tornado
# (tornado/http1connection.py max_header_size), 16 KiB in h11 (_connection.py)
for _size in (16 * 1024, 64 * 1024):
    _FAMILY_CELLS[f"8-member-families-filling-{_size // 1024}k"] = (
        _families_filling(_size, 8),
        _families_filling(_size, 8).count("_8="),
        "".join("a" * 8 for _ in range(8)),
    )
    _FAMILY_CELLS[f"2-member-families-filling-{_size // 1024}k"] = (
        _families_filling(_size, 2),
        _families_filling(_size, 2).count("_2="),
        _TWO_MEMBER_JOIN[:16],
    )
_CELLS["255-pairs-each-its-own-stem"] = (
    "; ".join(f"{chr(97 + i // 26)}{chr(97 + i % 26)}={'a' * 8}" for i in range(255)),
    0,
)


@pytest.mark.parametrize("cell", sorted(_FAMILY_CELLS))
def test_an_out_of_order_family_costs_the_pair_scan_plus_one_join_each(
    cell: str,
) -> None:
    cookie, joins, sample = _FAMILY_CELLS[cell]
    ours = _count("head", cookie, 0)
    base = _count("ref", cookie, 0)
    one = _count("ref", f"x={sample}", 0)
    none = _count("ref", "", 0)

    assert ours["hit"] == base["hit"]
    for measure in ("ops", "ccalls"):
        join = min(cast(list[int], one[measure])) - min(cast(list[int], none[measure]))
        assert (
            min(cast(list[int], ours[measure]))
            <= min(cast(list[int], base[measure])) + joins * join
        ), cell
