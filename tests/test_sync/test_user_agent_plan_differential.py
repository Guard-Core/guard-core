"""A fixed set of 200 random accepted chains against `re.search` on fixed headers of
up to 512 octets (code points above U+00FF included): the verdicts are equal."""

import random
import re
from collections.abc import Iterator
from itertools import islice

from pydantic import ValidationError

from guard_core.models import SyncSecurityConfig
from guard_core.sync.utils import is_user_agent_allowed

CHAINS = 200
HEADERS_PER_CHAIN = 120
ALPHABET = list("abcABK&/12 _-") + ["\n", "\r", "à", "€", "K", "İ", "\U0001f600"]
ATOMS = ["a", "b", "&", "/", r"\d", r"\w", "[0-9]", "[^&]", "[a-c]", r"\s", "."]
ATOMS += ["[àé]", "[à-ÿ]", "[€-₿]", "[^é]", "[^€]"]
ATOMS += ["à", "€", "k", "K", "B", r"\.", "-"]
LITERAL_CHARS = "abc/&kà€1"


def _pieces(rng: random.Random, count: int, fixed: bool) -> str:
    repeats = ["", "", "{2}"] if fixed else ["", "", "", "{2}", "{0,2}", "{1,3}", "?"]
    return "".join(rng.choice(ATOMS) + rng.choice(repeats) for _ in range(count))


def _segment(rng: random.Random, last: bool, stop: str = "") -> str:
    parts = ["".join(rng.choice(LITERAL_CHARS) for _ in range(rng.randint(1, 3)))]
    if stop and rng.random() < 0.4:
        # A fixed-length segment holding its own joiner's stop character twice, so
        # an occurrence can overlap the next one (`&&` in `&&&y`, 6.1265).
        parts = [stop * 2]
    if rng.random() < 0.5:
        parts.append(_pieces(rng, rng.randint(1, 2), not last))
    if rng.random() < 0.3:
        width = rng.randint(1, 2)
        branches = ["".join(rng.choice("abcà") for _ in range(width))] * 0
        branches = ["".join(rng.choice("abcà") for _ in range(width)) for _ in range(2)]
        parts.append("(" + "|".join(branches) + ")")
    rng.shuffle(parts)
    return "".join(parts)


def _chain(rng: random.Random) -> str:
    count = rng.choice([1, 1, 2, 2, 3])
    joiners = [".*", ".*", "[^&]*", "[^a]*", "[^/]*", "[^&]*", "[^/]*"]
    out = ""
    for index in range(count):
        joiner = rng.choice(joiners) if index < count - 1 else ""
        stop = joiner[2] if joiner.startswith("[^") and joiner[2] in "&/" else ""
        out += _segment(rng, index == count - 1, stop) + joiner
    out = "^" + out if rng.random() < 0.2 else out
    out = out + "$" if rng.random() < 0.2 else out
    return "(?s)" + out if rng.random() < 0.1 else out


def _headers(rng: random.Random, pattern: str) -> list[str]:
    pieces = re.findall("[abck/&1à€]+", pattern)
    headers = []
    for _ in range(HEADERS_PER_CHAIN):
        header = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 60)))
        if pieces and rng.random() < 0.6:
            header += "".join(
                rng.choice(pieces) + rng.choice(["", "x", "&", "\n"])
                for _ in range(rng.randint(1, 4))
            )
        if pieces and rng.random() < 0.4:
            piece = rng.choice(pieces)
            header += piece + piece[-1] * rng.randint(1, 2) + rng.choice(pieces)
        if rng.random() < 0.15:
            padded = "y" * rng.randint(100, 400) + header
            header = padded if len(padded.encode("utf-8")) <= 512 else header
        headers.append(header)
    return headers


def _accepted_chains() -> Iterator[str]:
    rng = random.Random(863)
    found = 0
    while found < CHAINS:
        pattern = _chain(rng)
        try:
            SyncSecurityConfig(enable_redis=False, blocked_user_agents=[pattern])
        except ValidationError:
            continue
        found += 1
        yield pattern


def test_200_accepted_chains_give_the_whole_header_search_verdict() -> None:
    rng = random.Random(851)
    positives = 0
    for pattern in _accepted_chains():
        config = SyncSecurityConfig(enable_redis=False, blocked_user_agents=[pattern])
        reference = re.compile(pattern.replace("$", r"\Z"), re.IGNORECASE | re.ASCII)
        for header in _headers(rng, pattern):
            want = reference.search(header) is not None
            allowed = is_user_agent_allowed(header, config)
            assert (not allowed) is want, (pattern, header)
            positives += want
    assert positives > 1000


def test_the_headers_reach_the_cap_and_carry_code_points_above_latin_1() -> None:
    longest = 0
    above = 0
    rng = random.Random(1)
    for pattern in islice(_accepted_chains(), 20):
        for header in _headers(rng, pattern):
            longest = max(longest, len(header.encode("utf-8")))
            above += any(ord(c) > 0xFF for c in header)
    assert above > 100
    assert longest > 300
    assert longest <= 512
