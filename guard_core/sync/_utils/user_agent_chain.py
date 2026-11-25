"""Chains of a blocked user-agent pattern: reading the segments and joiners, and
the rules that make every accepted chain linear under any backtracking engine."""

from guard_core.sync._utils.user_agent_syntax import (
    PRODUCT_CAP,
    SEGMENT_CAP,
    Alt,
    Atom,
    Branch,
    Chain,
    Flags,
    Interval,
    Piece,
    Segment,
    complement,
    intervals_of,
    read_atom,
    read_flags,
    read_group,
    read_pieces,
    read_quantifier,
    refuse,
    split_top_level,
)

_WARN_NEAREST = "a chain of literals joined by .* or [^X]*"


def _starts_anchored(text: str) -> tuple[bool, int]:
    if text.startswith("^"):
        return True, 1
    return (True, 2) if text.startswith("\\A") else (False, 0)


def _joiner_of(atom: Atom) -> Atom | None:
    if not atom.negated:
        raise refuse("a * repeat that is not .* or [^X]*", "use a bounded repeat {0,8}")
    stops = Atom(None, False, atom.members, atom.wide)
    return stops if atom.members or atom.wide else None


def _end_anchor_at(text: str, i: int) -> int:
    if text[i] == "$":
        return i + 1
    return i + 2 if text.startswith("\\Z", i) else -1


def _close_segment(
    current: list[Alt],
    segments: list[Segment],
    joiners: list[Atom | None],
    joiner: Atom | None,
    start_anchored: bool,
) -> None:
    if not current and segments:
        raise refuse("two joiners in a row", "merge them into one .*")
    if not current and not start_anchored:
        return
    segments.append(tuple(current))
    joiners.append(joiner)
    if len(segments) > SEGMENT_CAP:
        raise refuse(
            f"more than {SEGMENT_CAP} segments",
            f"split it into patterns of at most {SEGMENT_CAP} segments",
        )


def _finish_chain(
    current: list[Alt],
    segments: list[Segment],
    joiners: list[Atom | None],
    anchors: tuple[bool, bool],
) -> Chain:
    start, end = anchors
    if current or not joiners or (end and joiners):
        segments.append(tuple(current))
    elif joiners:
        joiners.pop()
    if len(segments) > SEGMENT_CAP:
        raise refuse(f"more than {SEGMENT_CAP} segments", _WARN_NEAREST)
    if not segments:
        raise refuse("an empty pattern", "name the text to block")
    return Chain(tuple(segments), tuple(joiners), start, end)


def parse_chain(text: str, flags: Flags) -> Chain:
    start_anchored, i = _starts_anchored(text)
    segments: list[Segment] = []
    joiners: list[Atom | None] = []
    current: list[Alt] = []
    end_anchored = False
    while i < len(text):
        after_anchor = _end_anchor_at(text, i)
        if after_anchor >= 0:
            if after_anchor != len(text):
                raise refuse("an end anchor inside the pattern", "anchor at the end")
            end_anchored = True
            break
        if text[i] == "(":
            group, i = read_group(text, i, flags)
            current.extend(group)
            continue
        atom, i = read_atom(text, i, flags)
        lo, hi, i, star = read_quantifier(text, i)
        if star:
            joiner = _joiner_of(atom)
            _close_segment(current, segments, joiners, joiner, start_anchored)
            current = []
        else:
            current.append((((atom, lo, hi),),))
    return _finish_chain(current, segments, joiners, (start_anchored, end_anchored))


def _anchored(chain: Chain) -> bool:
    return chain.start_anchored or chain.end_anchored


def parse_chains(pattern: str) -> tuple[Chain, ...]:
    text, flags = read_flags(pattern)
    parts = split_top_level(text) if "|" in text else [text]
    if len(parts) == 1:
        return (parse_chain(text, flags),)
    chains = [parse_chain(part, flags) for part in parts]
    if all(_anchored(chain) for chain in chains):
        return tuple(chains)
    if any(len(c.segments) > 1 or _anchored(c) for c in chains):
        raise refuse(
            "a top-level | with an unanchored branch next to a joiner or anchor",
            "anchor every branch (^a|b$), or wrap the alternatives in a group",
        )
    branches: tuple[Branch, ...] = tuple(read_pieces(part, flags) for part in parts)
    return (Chain(((branches,),), (), False, False),)


def _overlap(first: "tuple[Interval, ...]", second: "tuple[Interval, ...]") -> bool:
    return any(a <= d and c <= b for a, b in first for c, d in second)


def piece_intersects(a: Atom, b: Atom) -> bool:
    if a.negated and b.negated:
        return True
    if a.negated or b.negated:
        stops, other = (a, b) if a.negated else (b, a)
        return _overlap(intervals_of(other), complement(intervals_of(stops)))
    return _overlap(intervals_of(a), intervals_of(b))


def _branch_bounds(branch: Branch) -> tuple[int, int]:
    return sum(p[1] for p in branch), sum(p[2] for p in branch)


def alt_bounds(alt: Alt) -> tuple[int, int]:
    bounds = [_branch_bounds(branch) for branch in alt]
    return min(b[0] for b in bounds), max(b[1] for b in bounds)


def segment_bounds(segment: Segment) -> tuple[int, int]:
    bounds = [alt_bounds(alt) for alt in segment]
    return sum(b[0] for b in bounds), sum(b[1] for b in bounds)


def _is_fixed(segment: Segment) -> bool:
    for alt in segment:
        widths = {_branch_bounds(branch) for branch in alt}
        if len(widths) != 1 or next(iter(widths))[0] != next(iter(widths))[1]:
            return False
    return True


def _check_adjacent_repeats(branch_pieces: list[Piece]) -> None:
    open_atoms: list[Atom] = []
    for atom, lo, hi in branch_pieces:
        if lo < hi:
            if any(piece_intersects(atom, other) for other in open_atoms):
                raise refuse(
                    "two repeats that can match the same characters, adjacent or "
                    "separated only by optional items",
                    "put a literal between them",
                )
            open_atoms.append(atom)
        if lo >= 1:
            open_atoms = open_atoms[-1:] if lo < hi else []


def _segment_branches(segment: Segment) -> list[list[Piece]]:
    singles: list[Piece] = []
    for alt in segment:
        if len(alt) == 1:
            singles.extend(alt[0])
    branches = [singles]
    branches.extend(list(branch) for alt in segment if len(alt) > 1 for branch in alt)
    return branches


def _product_of(segment: Segment) -> int:
    product = 1
    for alt in segment:
        widest = max(_product_of_pieces(branch) for branch in alt)
        product *= widest
    return product


def _product_of_pieces(branch: Branch) -> int:
    product = 1
    for _atom, lo, hi in branch:
        product *= hi - lo + 1
    return product


def check_segment(segment: Segment, *, last: bool) -> None:
    if sum(len(alt) > 1 for alt in segment) > 1:
        raise refuse("more than one alternation in a segment", "use one group (a|b)")
    if not last and not _is_fixed(segment):
        raise refuse(
            "a variable-length segment before a joiner",
            "give it a fixed length ({n} repeats, equal-length alternatives)",
        )
    for pieces in _segment_branches(segment):
        _check_adjacent_repeats(pieces)
    if _product_of(segment) > PRODUCT_CAP:
        raise refuse(
            f"a segment whose repeat choices multiply past {PRODUCT_CAP}",
            "narrow the repeat counts",
        )


def _literal_runs(branch: Branch) -> list[tuple[int, ...]]:
    runs: list[tuple[int, ...]] = []
    current: tuple[int, ...] = ()
    for atom, lo, hi in branch:
        if atom.codepoint is not None and lo >= 1:
            current += (atom.codepoint,) * lo
            if lo == hi:
                continue
        runs.append(current)
        current = ()
    runs.append(current)
    return runs


def _branch_literal(branch: Branch) -> tuple[int, ...]:
    return max(_literal_runs(branch), key=len)


def required_literals(segment: Segment) -> tuple[tuple[int, ...], ...]:
    """The literals one of which every match of the segment contains, or ()."""
    candidates: list[tuple[tuple[int, ...], ...]] = []
    run: list[Piece] = []
    for alt in segment:
        if len(alt) == 1:
            run.extend(alt[0])
            continue
        candidates.append((_branch_literal(tuple(run)),))
        run = []
        candidates.append(tuple(_branch_literal(branch) for branch in alt))
    candidates.append((_branch_literal(tuple(run)),))
    best = max(candidates, key=lambda c: min(len(lit) for lit in c))
    return best if min(len(lit) for lit in best) else ()


def needs_scan(chain: Chain) -> bool:
    return bool(chain.joiners) or not _anchored(chain)


def matches_every_user_agent(chain: Chain) -> bool:
    """A chain of anchors and joiners only, not pinned at both ends, matches an
    empty stretch of every header (`^`, `$`, `^.*`)."""
    return not any(chain.segments) and not (chain.start_anchored and chain.end_anchored)


def check_chain(chain: Chain) -> None:
    if matches_every_user_agent(chain):
        raise refuse(
            "a pattern that matches every user agent",
            "use ^$ to block only an empty User-Agent (block_empty_user_agent=True "
            "also blocks an absent or blank one), or name the text to block",
        )
    last = len(chain.segments) - 1
    for index, segment in enumerate(chain.segments):
        check_segment(segment, last=index == last)
    if not needs_scan(chain):
        return
    found = [bool(required_literals(s)) for s in chain.segments if s]
    if not found or not all(found):
        raise refuse(
            "a segment without a literal to look for",
            "add a literal of one or more characters to every segment, or write a "
            "repeat of a character as {1,n} instead of {0,n} (a class repeat such "
            "as [ab]{1,2} has no single literal: put a literal next to it)",
        )


def parse_pattern(pattern: str) -> tuple[Chain, ...]:
    chains = parse_chains(pattern)
    for chain in chains:
        check_chain(chain)
    return chains
