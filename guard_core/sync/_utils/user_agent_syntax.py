"""The accepted syntax of a blocked user-agent pattern, read into a chain.

A pattern is accepted only when it reads as ``S1 J1 S2 ... Sk``: segments of
literals, escapes, ASCII classes and bounded repeats, joined by ``.*`` or
``[^X]*``, with anchors at the ends only and the global flags ``i`` and ``s``
only. Everything else is refused with a reason and the nearest accepted form.
The reader is one iterative pass: no recursion, so no pattern can exhaust the
stack, and it stops at the segment cap.
"""

from dataclasses import dataclass

KIND_UNSUPPORTED_SYNTAX = "blocked_user_agents.unsupported_syntax"
KIND_OVER_LENGTH = "blocked_user_agents.over_length"
MAX_HEADER_OCTETS = 512
REPEAT_CAP = 8
SEGMENT_CAP = 6
PRODUCT_CAP = 256

_DIGITS = frozenset(range(48, 58))
_WORD = frozenset(range(48, 58)) | frozenset(range(65, 91)) | frozenset(range(97, 123))
_WORD = _WORD | {95}
_SPACE = frozenset({9, 10, 11, 12, 13, 32})
_CLASS_ESCAPES = {"d": _DIGITS, "w": _WORD, "s": _SPACE}
_CONTROL_ESCAPES = {"n": 10, "r": 13, "t": 9, "f": 12, "v": 11}
_HEX = {"x": 2, "u": 4}


class UnsupportedUserAgentSyntax(ValueError):
    kind = KIND_UNSUPPORTED_SYNTAX

    def __init__(self, reason: str, nearest: str) -> None:
        super().__init__(f"{reason}. Nearest accepted form: {nearest}")
        self.reason = reason
        self.nearest = nearest


@dataclass(frozen=True)
class Atom:
    """One character: a literal code point, or a class of ASCII members and wide
    (above U+007F) intervals; a negated class accepts every other character."""

    codepoint: int | None
    negated: bool = False
    members: frozenset[int] = frozenset()
    wide: "tuple[Interval, ...]" = ()


Interval = tuple[int, int]
Piece = tuple[Atom, int, int]
Branch = tuple[Piece, ...]
Alt = tuple[Branch, ...]
Segment = tuple[Alt, ...]


@dataclass(frozen=True)
class Chain:
    segments: tuple[Segment, ...]
    joiners: tuple[Atom | None, ...]
    start_anchored: bool
    end_anchored: bool


@dataclass(frozen=True)
class Flags:
    dotall: bool = False


def refuse(reason: str, nearest: str) -> UnsupportedUserAgentSyntax:
    return UnsupportedUserAgentSyntax(reason, nearest)


def fold(codepoint: int) -> int:
    return codepoint + 32 if 65 <= codepoint <= 90 else codepoint


def literal(codepoint: int) -> Atom:
    return Atom(fold(codepoint))


def merge_intervals(intervals: "list[Interval]") -> "tuple[Interval, ...]":
    merged: list[Interval] = []
    for low, high in sorted(intervals):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return tuple(merged)


def intervals_of(atom: Atom) -> "tuple[Interval, ...]":
    """The code points a positive reading of the atom names."""
    if atom.codepoint is not None:
        return ((atom.codepoint, atom.codepoint),)
    points = [(m, m) for m in atom.members]
    return merge_intervals(points + list(atom.wide))


def complement(intervals: "tuple[Interval, ...]") -> "tuple[Interval, ...]":
    out: list[Interval] = []
    start = 0
    for low, high in intervals:
        if low > start:
            out.append((start, low - 1))
        start = high + 1
    if start <= 0x10FFFF:
        out.append((start, 0x10FFFF))
    return tuple(out)


def _folded_members(members: frozenset[int]) -> frozenset[int]:
    return frozenset(fold(m) for m in members)


def _read_hex_escape(text: str, i: int) -> tuple[Atom, int]:
    width = _HEX[text[i + 1]]
    digits = text[i + 2 : i + 2 + width]
    try:
        value = int(digits, 16) if len(digits) == width else -1
    except ValueError:
        value = -1
    if value < 0 or not digits.isalnum():
        raise refuse(
            f"a malformed \\{text[i + 1]} escape", "write the character itself"
        )
    return literal(value), i + 2 + width


def read_escape(text: str, i: int) -> tuple[Atom, int]:
    if i + 1 >= len(text):
        raise refuse("a trailing backslash", "escape it as \\\\")
    c = text[i + 1]
    if c in _CLASS_ESCAPES:
        return Atom(None, False, _folded_members(_CLASS_ESCAPES[c])), i + 2
    if c.lower() in _CLASS_ESCAPES:
        return Atom(None, True, _folded_members(_CLASS_ESCAPES[c.lower()])), i + 2
    if c in _HEX:
        return _read_hex_escape(text, i)
    if c in _CONTROL_ESCAPES:
        return literal(_CONTROL_ESCAPES[c]), i + 2
    if c.isascii() and c.isalnum():
        raise refuse(
            f"the escape \\{c} (word boundaries, backreferences and the like)",
            "match the text literally, or use \\d, \\w, \\s",
        )
    return literal(ord(c)), i + 2


ClassPart = tuple[frozenset[int], "tuple[Interval, ...]"]


def _class_char(text: str, j: int) -> tuple[int | None, ClassPart, int]:
    if text[j] == "\\":
        atom, after = read_escape(text, j)
        if atom.negated:
            raise refuse("a negated escape inside a class", "list the characters")
        if atom.codepoint is None:
            return None, (atom.members, ()), after
        return atom.codepoint, (frozenset(), ()), after
    return ord(text[j]), (frozenset(), ()), j + 1


def _span(first: int, last: int) -> ClassPart:
    ascii_part = frozenset(range(first, min(last, 127) + 1))
    wide = ((max(first, 128), last),) if last >= 128 else ()
    return ascii_part, wide


def _read_range_end(text: str, j: int, first: int) -> tuple[ClassPart, int]:
    last, extra, after = _class_char(text, j + 1)
    if last is None or extra[0]:
        raise refuse("a range ending in a class escape", "list the characters")
    if last < first:
        raise refuse("a reversed range in a class", "write the range low to high")
    return _span(first, last), after


def _read_class_member(text: str, j: int) -> tuple[ClassPart, int]:
    single, part, after = _class_char(text, j)
    if single is None:
        return part, after
    is_range = text[after : after + 1] == "-" and text[after + 1 : after + 2] != "]"
    if is_range and after + 1 < len(text):
        return _read_range_end(text, after, single)
    return _span(single, single), after


def read_class(text: str, i: int) -> tuple[Atom, int]:
    j = i + 1
    negated = text[j : j + 1] == "^"
    j += negated
    members: set[int] = set()
    wide: list[Interval] = []
    first = True
    while True:
        if j >= len(text):
            raise refuse("an unterminated class", "close the class with ]")
        if text[j] == "]" and not first:
            break
        first = False
        (added, added_wide), j = _read_class_member(text, j)
        members |= added
        wide.extend(added_wide)
    folded = _folded_members(frozenset(members))
    return Atom(None, negated, folded, merge_intervals(wide)), j + 1


def read_atom(text: str, i: int, flags: Flags) -> tuple[Atom, int]:
    c = text[i]
    if c == "\\":
        return read_escape(text, i)
    if c == "[":
        return read_class(text, i)
    if c == ".":
        return Atom(None, True, frozenset() if flags.dotall else frozenset({10})), i + 1
    if c in "^$":
        raise refuse(f"{c!r} inside the pattern", "anchors belong at the ends only")
    if c in "(){|}":
        raise refuse(f"the character {c!r} here", f"escape it as \\{c}")
    if c in "?*+":
        raise refuse(f"a repeat {c!r} with nothing to repeat", "repeat a character")
    return literal(ord(c)), i + 1


def _read_braces(text: str, i: int) -> tuple[int, int, int]:
    close = text.find("}", i)
    body = text[i + 1 : close] if close > 0 else ""
    lo_text, comma, hi_text = body.partition(",")
    if not lo_text.isascii() or not lo_text.isdigit():
        raise refuse("a { that is not a bounded repeat", "escape a literal { as \\{")
    if comma and not (hi_text.isascii() and hi_text.isdigit()):
        raise refuse(
            "an open-ended repeat {m,}",
            f"cap it, for example {{{lo_text},{REPEAT_CAP}}}",
        )
    lo = int(lo_text)
    hi = int(hi_text) if comma else lo
    if hi > REPEAT_CAP or lo > hi:
        raise refuse(
            f"a repeat count outside 0 to {REPEAT_CAP} or reversed",
            f"use {{m,n}} with n at most {REPEAT_CAP}",
        )
    return lo, hi, close + 1


def read_quantifier(text: str, i: int) -> tuple[int, int, int, bool]:
    """(lo, hi, next index, is_star)."""
    c = text[i : i + 1]
    if c == "*":
        return 0, 0, i + 1, True
    if c == "+":
        raise refuse(
            "an unbounded + repeat", f"use {{1,{REPEAT_CAP}}} or a literal run"
        )
    if c == "?":
        lo, hi, after = 0, 1, i + 1
    elif c == "{":
        lo, hi, after = _read_braces(text, i)
    else:
        return 1, 1, i, False
    if text[after : after + 1] in ("?", "+", "*", "{"):
        raise refuse("a lazy, possessive or stacked repeat", "use one greedy repeat")
    return lo, hi, after, False


def read_pieces(text: str, flags: Flags) -> Branch:
    """A branch inside a group: atoms with bounded repeats, nothing else."""
    pieces: list[Piece] = []
    i = 0
    while i < len(text):
        atom, i = read_atom(text, i, flags)
        lo, hi, i, star = read_quantifier(text, i)
        if star:
            raise refuse("a * repeat inside a group", "put the joiner between segments")
        pieces.append((atom, lo, hi))
    return tuple(pieces)


def split_top_level(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    in_class = False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            i += 1 + (text[i + 1 : i + 2] == "^")
            i += text[i : i + 1] == "]"
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "|" and depth == 0:
            parts.append(text[start:i])
            start = i + 1
        i += 1
    parts.append(text[start:])
    return parts


def _group_end(text: str, start: int) -> int:
    i = start
    in_class = False
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if in_class:
            in_class = c != "]"
        elif c == "[":
            in_class = True
            i += 1 + (text[i + 1 : i + 2] == "^")
            i += text[i : i + 1] == "]"
            continue
        elif c == "(":
            raise refuse("a nested group", "write the alternatives in one group")
        elif c == ")":
            return i
        i += 1
    raise refuse("an unterminated group", "close the group with )")


def read_group(text: str, i: int, flags: Flags) -> tuple[Segment, int]:
    if text[i + 1 : i + 2] == "?" and text[i + 2 : i + 3] != ":":
        raise refuse(
            "a lookaround, named group or scoped flag", "use a plain (a|b) group"
        )
    body_start = i + 3 if text.startswith("(?:", i) else i + 1
    end = _group_end(text, body_start)
    if text[end + 1 : end + 2] in ("?", "*", "+", "{"):
        raise refuse("a repeated group", "repeat a single character or class instead")
    branches = tuple(
        read_pieces(part, flags) for part in split_top_level(text[body_start:end])
    )
    if len(branches) == 1:
        return tuple(((piece,),) for piece in branches[0]), end + 1
    return (branches,), end + 1


def read_flags(pattern: str) -> tuple[str, Flags]:
    if not pattern.startswith("(?") or ")" not in pattern:
        return pattern, Flags()
    close = pattern.index(")")
    letters = pattern[2:close]
    if (
        not letters
        or not set(letters) <= {"i", "s"}
        or len(set(letters)) != len(letters)
    ):
        return pattern, Flags()
    return pattern[close + 1 :], Flags(dotall="s" in letters)
