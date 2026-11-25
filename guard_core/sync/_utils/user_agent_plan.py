"""The plan of a blocked user-agent pattern: compiled segments over the header's
octets, and the sequential search that gives the whole-header verdict.

The header is turned into octets (latin-1 when every code point fits, else UTF-8
with surrogatepass) and lowered once with ``bytes.lower()``, which folds ASCII
only. Every pattern is compiled twice, once per encoding, so a non-ASCII literal
gives the same verdict whatever else the header holds.
"""

import logging
import re
import threading
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial

from guard_core.sync._utils.user_agent_chain import needs_scan as chain_needs_scan
from guard_core.sync._utils.user_agent_chain import (
    parse_pattern,
    required_literals,
)
from guard_core.sync._utils.user_agent_syntax import (
    MAX_HEADER_OCTETS,
    Alt,
    Atom,
    Branch,
    Chain,
    Piece,
    Segment,
    UnsupportedUserAgentSyntax,
    complement,
    intervals_of,
)

logger = logging.getLogger("guard_core")

_MULTIBYTE = (
    r"[\xc0-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf7][\x80-\xbf]{3}"
)
_PLAN_SET_CACHE_SIZE = 128


@dataclass(frozen=True)
class SegmentPlan:
    rx: "re.Pattern[bytes]"
    rx_end: "re.Pattern[bytes]"
    max_bytes: int


@dataclass(frozen=True)
class Form:
    """One chain compiled for one encoding of the header."""

    segments: tuple[SegmentPlan, ...]
    joiners: "tuple[re.Pattern[bytes] | None, ...]"
    gate: tuple[bytes, ...]
    also: tuple[tuple[bytes, ...], ...]
    tail: "re.Pattern[bytes] | None"
    latin1: bool
    single: bool
    start_anchored: bool
    end_anchored: bool


Matcher = Callable[[bytes], bool]
Entry = tuple[str, Matcher]


class PlanSet:
    """The plans of one pattern list. The latin-1 forms are built with the set; the
    UTF-8 forms the first time a header needs them (most headers are ASCII, and a
    compile costs far more than a request)."""

    __slots__ = ("_parsed", "latin1", "_utf8", "needs_scan")

    def __init__(self, parsed: tuple[tuple[str, Chain], ...]) -> None:
        self._parsed = parsed
        self.needs_scan = any(chain_needs_scan(chain) for _, chain in parsed)
        self.latin1 = _entries_of(parsed, False)
        self._utf8: tuple[Entry, ...] | None = None

    def entries_for(self, utf8: bool) -> tuple[Entry, ...]:
        if not utf8:
            return self.latin1
        if self._utf8 is None:
            self._utf8 = _entries_of(self._parsed, True)
        return self._utf8


@dataclass(frozen=True)
class UserAgentVerdict:
    pattern: str | None
    over_length: int | None


def _encode(codepoint: int, utf8: bool) -> bytes | None:
    if utf8:
        return chr(codepoint).encode("utf-8", "surrogatepass")
    return bytes([codepoint]) if codepoint < 256 else None


def _escaped(raw: bytes) -> str:
    return "".join(f"\\x{b:02x}" for b in raw)


_NEVER = "(?!)"


def _byte_class(values: bytes, *, negated: bool) -> str:
    if negated:
        return f"[^{_escaped(values)}]" if values else "[\\x00-\\xff]"
    return f"[{_escaped(values)}]" if values else _NEVER


def _latin1_values(atom: Atom) -> bytes:
    wide = {c for low, high in atom.wide for c in range(low, min(high, 255) + 1)}
    return bytes(sorted(atom.members | wide))


def _utf8_sequences(low: int, high: int) -> list[list[tuple[int, int]]]:
    """UTF-8 byte-range sequences covering the code points low..high (a lone
    surrogate included, as surrogatepass encodes it)."""
    for limit in (0x7F, 0x7FF, 0xFFFF):
        if low <= limit < high:
            return _utf8_sequences(low, limit) + _utf8_sequences(limit + 1, high)
    if high < 0x80:
        return [[(low, high)]]
    for width in (1, 2, 3):
        mask = (1 << (6 * width)) - 1
        if low & ~mask != high & ~mask:
            if low & mask:
                return _utf8_sequences(low, low | mask) + _utf8_sequences(
                    (low | mask) + 1, high
                )
            if high & mask != mask:
                return _utf8_sequences(low, (high & ~mask) - 1) + _utf8_sequences(
                    high & ~mask, high
                )
    first = chr(low).encode("utf-8", "surrogatepass")
    last = chr(high).encode("utf-8", "surrogatepass")
    return [list(zip(first, last, strict=True))]


def _sequence_text(sequence: list[tuple[int, int]]) -> str:
    return "".join(f"[\\x{a:02x}-\\x{b:02x}]" for a, b in sequence)


def _utf8_class(atom: Atom) -> str:
    intervals = intervals_of(atom)
    if atom.negated:
        intervals = complement(intervals)
    sequences = [seq for low, high in intervals for seq in _utf8_sequences(low, high)]
    return "(?:" + "|".join(_sequence_text(seq) for seq in sequences) + ")"


def _atom_text(atom: Atom, utf8: bool) -> str:
    if atom.codepoint is not None:
        raw = _encode(atom.codepoint, utf8)
        return _NEVER if raw is None else _escaped(raw)
    if not utf8:
        return _byte_class(_latin1_values(atom), negated=atom.negated)
    if atom.wide:
        return _utf8_class(atom)
    members = _escaped(bytes(sorted(atom.members)))
    if not atom.negated:
        return f"[{members}]"
    return f"(?:[^{members}\\x80-\\xff]|{_MULTIBYTE})"


def _atom_max_width(atom: Atom, utf8: bool) -> int:
    if atom.codepoint is not None:
        raw = _encode(atom.codepoint, utf8)
        return 1 if raw is None else len(raw)
    return 4 if utf8 and (atom.negated or atom.wide) else 1


def _piece_text(piece: Piece, utf8: bool) -> str:
    atom, lo, hi = piece
    text = _atom_text(atom, utf8)
    return text if (lo, hi) == (1, 1) else f"(?:{text}){{{lo},{hi}}}"


def _branch_text(branch: Branch, utf8: bool) -> str:
    return "".join(_piece_text(piece, utf8) for piece in branch)


def _alt_text(alt: Alt, utf8: bool) -> str:
    joined = "|".join(_branch_text(branch, utf8) for branch in alt)
    return joined if len(alt) == 1 else f"(?:{joined})"


def _branch_max_width(branch: Branch, utf8: bool) -> int:
    return sum(_atom_max_width(atom, utf8) * hi for atom, _lo, hi in branch)


def _segment_max_width(segment: Segment, utf8: bool) -> int:
    return sum(
        max(_branch_max_width(branch, utf8) for branch in alt) for alt in segment
    )


def _segment_text(segment: Segment, utf8: bool) -> str:
    return "".join(_alt_text(alt, utf8) for alt in segment)


def _segment_plan(segment: Segment, utf8: bool, *, ends_chain: bool) -> SegmentPlan:
    text = _segment_text(segment, utf8)
    rx = re.compile(text.encode("ascii"))
    # rx_end is read only for the last segment of an end-anchored chain
    rx_end = re.compile(f"(?:{text})\\Z".encode("ascii")) if ends_chain else rx
    return SegmentPlan(rx, rx_end, _segment_max_width(segment, utf8))


def _joiner_scan(stops: Atom | None, utf8: bool) -> "re.Pattern[bytes] | None":
    if stops is None:
        return None
    return re.compile(_atom_text(stops, utf8).encode("ascii"))


def _passing(stops: Atom | None, utf8: bool) -> str:
    """What a joiner consumes: every character but the stops."""
    if stops is None:
        return "[\\x00-\\xff]"
    return _atom_text(Atom(None, True, stops.members, stops.wide), utf8)


def _tail_of(chain: Chain, utf8: bool) -> "re.Pattern[bytes] | None":
    """The pair's second segment behind its joiner as one regex, matched at the end
    of the first segment: the joiner passes only what is not a stop, so the match is
    exactly a start of the segment at or before the next stop."""
    if len(chain.segments) != 2:
        return None
    text = _segment_text(chain.segments[1], utf8)
    end = "\\Z" if chain.end_anchored else ""
    return re.compile(
        f"(?:{_passing(chain.joiners[0], utf8)})*(?:{text}){end}".encode("ascii")
    )


def _shortest(option: tuple[tuple[int, ...], ...]) -> int:
    return min(len(literal) for literal in option)


def _options_of(chain: Chain) -> list[tuple[tuple[int, ...], ...]]:
    options = [required_literals(segment) for segment in chain.segments if segment]
    return [option for option in options if option]


def _gate_of(chain: Chain, utf8: bool) -> tuple[bytes, ...] | None:
    """The literals one of which a match needs; None when none can be encoded."""
    best = max(_options_of(chain), key=_shortest, default=())
    kept = _encoded_literals(best, utf8)
    return kept or (None if best else ())


def _also_of(chain: Chain, utf8: bool) -> tuple[tuple[bytes, ...], ...]:
    """The same for every other segment (one that has no encodable literal adds no
    check: the search of its segment answers)."""
    options = _options_of(chain)
    if not options:
        return ()
    best = max(range(len(options)), key=lambda i: _shortest(options[i]))
    others = (_encoded_literals(o, utf8) for i, o in enumerate(options) if i != best)
    return tuple(gate for gate in others if gate)


def _encoded_literals(
    option: tuple[tuple[int, ...], ...], utf8: bool
) -> tuple[bytes, ...]:
    raws = [_encode_literal(literal, utf8) for literal in option]
    return tuple(raw for raw in raws if raw is not None)


def _encode_literal(literal: tuple[int, ...], utf8: bool) -> bytes | None:
    raws = [_encode(cp, utf8) for cp in literal]
    return None if None in raws else b"".join(r for r in raws if r is not None)


def _form_of(chain: Chain, utf8: bool) -> Form | None:
    gate = _gate_of(chain, utf8)
    if gate is None:
        return None
    last = len(chain.segments) - 1
    segments = tuple(
        _segment_plan(segment, utf8, ends_chain=chain.end_anchored and i == last)
        for i, segment in enumerate(chain.segments)
    )
    return Form(
        segments,
        tuple(_joiner_scan(x, utf8) for x in chain.joiners),
        gate,
        _also_of(chain, utf8),
        _tail_of(chain, utf8),
        not utf8,
        len(segments) == 1,
        chain.start_anchored,
        chain.end_anchored,
    )


def _entries_of(parsed: tuple[tuple[str, Chain], ...], utf8: bool) -> tuple[Entry, ...]:
    forms = [(pattern, _form_of(chain, utf8)) for pattern, chain in parsed]
    return tuple(
        (pattern, _matcher_of(form)) for pattern, form in forms if form is not None
    )


def refusal_of(pattern: str) -> UnsupportedUserAgentSyntax | None:
    try:
        parse_pattern(pattern)
    except UnsupportedUserAgentSyntax as refused:
        return refused
    return None


def _joiner_limit(scan: "re.Pattern[bytes] | None", data: bytes, end: int) -> int:
    if scan is None:
        return len(data)
    found = scan.search(data, end)
    return found.start() if found else len(data)


def _find(
    form: Form, index: int, window: tuple[int, int], data: bytes
) -> tuple[int, int] | None:
    segment = form.segments[index]
    lo, hi = window
    if index == len(form.segments) - 1 and form.end_anchored:
        found = segment.rx_end.search(data, max(lo, len(data) - segment.max_bytes))
    else:
        reach = min(len(data), hi + segment.max_bytes)
        anchored = index == 0 and form.start_anchored
        found = (segment.rx.match if anchored else segment.rx.search)(data, lo, reach)
    if found is None or found.start() > hi:
        return None
    return found.start(), found.end()


def _walk(form: Form, data: bytes) -> bool:
    count = len(form.segments)
    lows = [0] * count
    highs = [len(data)] * count
    starts = [0] * count
    if form.start_anchored:
        highs[0] = 0
    index = 0
    while True:
        found = _find(form, index, (lows[index], highs[index]), data)
        if found is not None:
            if index == count - 1:
                return True
            starts[index] = found[0]
            index += 1
            lows[index] = found[1]
            highs[index] = _joiner_limit(form.joiners[index - 1], data, found[1])
            continue
        if index == 0 or form.joiners[index - 1] is None:
            return False
        before = index - 1
        lows[before] = max(
            starts[before] + 1, highs[index] + 1 - form.segments[before].max_bytes
        )
        index = before


def _single_matcher(form: Form, needed: bytes) -> Matcher:
    segment = form.segments[0]
    if not form.end_anchored:
        find = segment.rx.match if form.start_anchored else segment.rx.search
        return lambda data: needed in data and find(data) is not None
    reach, find_end = segment.max_bytes, segment.rx_end.search
    if form.start_anchored:
        full = segment.rx.fullmatch
        return lambda data: needed in data and full(data) is not None
    return lambda data: (
        needed in data and find_end(data, max(0, len(data) - reach)) is not None
    )


def _pair_matcher(
    form: Form, tail: "re.Pattern[bytes]", one: bytes, other: bytes
) -> Matcher:
    """_walk for two segments, with its list setup and calls taken out: the chain
    most patterns are, so a request pays for the searches and little else. The first
    occurrence of the first segment decides each X-free run, so a failed run jumps
    past its stop."""
    first = form.segments[0]
    find_first = first.rx.match if form.start_anchored else first.rx.search
    join_second = tail.match
    scan = form.joiners[0]
    find_stop = None if scan is None or form.start_anchored else scan.search
    reach = first.max_bytes
    exact = form.latin1  # one octet per character: every match is `reach` long

    def matches(data: bytes) -> bool:
        if one not in data or other not in data:
            return False
        low = 0
        while True:
            head = find_first(data, low)
            if head is None:
                return False
            after = head.end()
            if join_second(data, after) is not None:
                return True
            if find_stop is None:
                return False
            hit = find_stop(data, after)
            if hit is None:
                return False
            low = hit.start() - reach + 1
            if not exact:
                low = max(head.start() + 1, low)

    return matches


def _needs_of(gates: tuple[tuple[bytes, ...], ...]) -> tuple[bytes, bytes] | None:
    """The literals a header must hold, when each of at most two segments has one
    (b"" is held by every header)."""
    if len(gates) > 2 or any(len(gate) != 1 for gate in gates):
        return None
    one, other = (*(gate[0] for gate in gates), b"", b"")[:2]
    return one, other


def _gated(gates: tuple[tuple[bytes, ...], ...], matches: Matcher) -> Matcher:
    """matches behind the segments' literals: a header without one of a segment's
    literals cannot match, and the check is a C find."""
    if not gates:
        return matches

    def gated(data: bytes) -> bool:
        for gate in gates:
            for literal in gate:
                if literal in data:
                    break
            else:
                return False
        return matches(data)

    return gated


def _matcher_of(form: Form) -> Matcher:
    gates = ((form.gate,) if form.gate else ()) + form.also
    needs = _needs_of(gates)
    one, other = needs or (b"", b"")
    if form.single:
        return _gated(() if needs else gates, _single_matcher(form, one))
    if form.tail is None:
        return _gated(gates, partial(_walk, form))
    return _gated(() if needs else gates, _pair_matcher(form, form.tail, one, other))


def user_agent_octets(user_agent: str) -> tuple[bytes, bool]:
    try:
        return user_agent.encode("latin-1"), False
    except UnicodeEncodeError:
        return user_agent.encode("utf-8", "surrogatepass"), True


def user_agent_verdict(plans: PlanSet, user_agent: str) -> UserAgentVerdict | None:
    try:
        octets = user_agent.encode("latin-1")
        entries = plans.latin1
    except UnicodeEncodeError:
        octets = user_agent.encode("utf-8", "surrogatepass")
        entries = plans.entries_for(True)
    if len(octets) > MAX_HEADER_OCTETS and plans.needs_scan:
        return UserAgentVerdict(None, len(octets))
    data = octets.lower()
    for pattern, matches in entries:
        if matches(data):
            return UserAgentVerdict(pattern, None)
    return None


_plan_sets: dict[tuple[str, ...], PlanSet] = {}
_plan_sets_guard = threading.Lock()


def build_plan_set(patterns: tuple[str, ...]) -> PlanSet:
    """The plans of the accepted patterns; a refused one is left out with a warning."""
    parsed: list[tuple[str, Chain]] = []
    for pattern in patterns:
        try:
            parsed.extend((pattern, chain) for chain in parse_pattern(pattern))
        except UnsupportedUserAgentSyntax:
            logger.warning(
                "blocked_user_agents: a pattern outside the supported syntax is not "
                "searched (%s)",
                UnsupportedUserAgentSyntax.kind,
            )
    return PlanSet(tuple(parsed))


def plan_set_of(patterns: list[str]) -> PlanSet:
    """The compiled plans of a pattern list, built once per distinct list."""
    key = tuple(patterns)
    try:
        return _plan_sets[key]
    except KeyError:
        return _remember_plan_set(key)


def _remember_plan_set(key: tuple[str, ...]) -> PlanSet:
    built = build_plan_set(key)
    with _plan_sets_guard:
        if len(_plan_sets) >= _PLAN_SET_CACHE_SIZE:
            del _plan_sets[next(iter(_plan_sets))]
        _plan_sets[key] = built
    return built
