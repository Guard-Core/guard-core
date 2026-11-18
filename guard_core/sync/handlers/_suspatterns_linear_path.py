import itertools
import re
from array import array
from collections.abc import Callable, Iterator
from functools import cached_property, lru_cache

from guard_core.sync.detection_engine.cache_stats import CacheStats, build_cache_stats
from guard_core.sync.handlers._suspatterns_linear_mandatory_table import (
    BUILTIN_MANDATORY_CHARACTERS,
)
from guard_core.sync.handlers._suspatterns_linear_path_source import (
    FLAT_CHAIN_CLASS,
    OPTIONAL_SEPARATOR,
    PATH_SEPARATORS,
    SEGMENT_STEP_RE,
    SEPARATOR,
    flattened,
    mandatory_characters,
    mandatory_key,
    row_pieces,
    without_spans,
    without_unbalanced_parentheses,
)
from guard_core.sync.handlers._suspatterns_literals import source_digest
from guard_core.sync.handlers._suspatterns_tail_buckets import (
    AlternationParts,
    BucketedTail,
    alternation_from_layout,
    split_alternation,
)

_MAX_BUILT_PATTERNS = 128
_BUCKET_MIN_CHARS = 2000
_UNSET = -2
_NO_END = -1
_STEP = SEGMENT_STEP_RE.match
_FLAT_RUN = re.compile(f"{FLAT_CHAIN_CLASS}*").finditer
_DOUBLE_SEPARATOR = re.compile(r"[/\\][/\\]").search
_EVERY_STEP = SEGMENT_STEP_RE.finditer
_PATH_SEPARATOR_TUPLE = tuple(PATH_SEPARATORS)


def unguarded_path(text: str, start: int) -> array:
    """Every position a chain of steps reaches from ``start``, with no per-step call.
    The run of path characters is found once (a single-character class, so the regex
    keeps no state per step) and cut after the last separator of its first stretch
    without a doubled separator: every segment inside is then closed by a separator,
    so no step search can run on to the end of a long run and fail there."""
    if text.startswith(_PATH_SEPARATOR_TUPLE, start):
        return array("i", (start,))
    limit = next(_FLAT_RUN(text, start)).end()
    doubled = _DOUBLE_SEPARATOR(text, start, limit)
    if doubled:
        limit = doubled.start() + 1
    closed = max(text.rfind("/", start, limit), text.rfind("\\", start, limit)) + 1
    if closed <= start:
        return array("i", (start,))
    steps = _EVERY_STEP(text, start, closed)
    return array("i", itertools.chain((start,), map(re.Match.end, steps)))


def tail_source_and_parts(piece: str) -> tuple[str, AlternationParts | None]:
    """The tail test source of a piece and its alternation split when it is long
    enough to bucket. A builtin piece is looked up in the generated table (its split
    is fixed by its text), so the first scan that reaches it scans nothing."""
    from guard_core.sync.handlers._suspatterns_linear_split_table import (
        BUILTIN_TAIL_SPLITS,
    )

    digest = source_digest(piece)
    if digest in BUILTIN_TAIL_SPLITS:
        removed, layout = BUILTIN_TAIL_SPLITS[digest]
        source = without_spans(piece, removed)
        return source, alternation_from_layout(source, layout)
    source = without_unbalanced_parentheses(piece)
    parts = split_alternation(source) if len(source) > _BUCKET_MIN_CHARS else None
    return source, parts


class _LinearPathRow:
    def __init__(
        self, flags: int, pieces: list[str], guards: list[str | None], source: str
    ) -> None:
        self._flags = flags
        self._source = source
        self._raw_pieces = [flattened(piece) for piece in pieces]
        self._separator_optional = without_unbalanced_parentheses(pieces[0]).endswith(
            "?"
        )
        self._guard_sources = guards
        self._built = lru_cache(maxsize=_MAX_BUILT_PATTERNS)(self._build)

    @cached_property
    def _guards(self) -> list[re.Pattern | None]:
        return [
            None if guard is None else re.compile(f"(?:{guard})", self._flags)
            for guard in self._guard_sources
        ]

    @cached_property
    def _tests(self) -> list[re.Pattern | BucketedTail]:
        return [self._tail_test(piece) for piece in self._raw_pieces[1:]]

    def _tail_test(self, piece: str) -> re.Pattern | BucketedTail:
        source, parts = tail_source_and_parts(piece)
        if parts is None:
            return re.compile(source, self._flags)
        return BucketedTail(parts, self._flags)

    @cached_property
    def _mandatory(self) -> tuple[frozenset[str], ...]:
        piece = self._raw_pieces[-1]
        tabled = BUILTIN_MANDATORY_CHARACTERS.get(mandatory_key(piece, self._flags))
        if tabled is None:
            return mandatory_characters(piece, self._flags)
        return tuple(map(frozenset, tabled))

    def _build(self, leading: int, counts: tuple[int, ...]) -> re.Pattern:
        needle = OPTIONAL_SEPARATOR if self._separator_optional else SEPARATOR
        parts = [self._raw_pieces[0].replace(needle, f"[/\\\\]{{{leading}}}", 1)]
        for count, piece in zip(counts, self._raw_pieces[1:], strict=True):
            parts.extend((f"{FLAT_CHAIN_CLASS}{{{count}}}", piece))
        return re.compile("".join(parts), self._flags)

    def _walk(
        self, text: str, chain: int, start: int, memo: array | None
    ) -> tuple[array, int]:
        guard = self._guards[chain]
        if guard is None and memo is None:
            return unguarded_path(text, start), _NO_END
        guard_match = None if guard is None else guard.match
        path = array("i")
        position = start
        while position != -1:
            if memo is not None and memo[position] != _UNSET:
                return path, memo[position]
            path.append(position)
            blocked = guard_match is not None and guard_match(text, position)
            step = None if blocked else _STEP(text, position)
            position = -1 if step is None else step.end()
        return path, _NO_END

    def _best_end(
        self, text: str, chain: int, start: int, memos: list[array | None]
    ) -> int:
        memo = memos[chain]
        if memo is None and chain:
            memo = memos[chain] = array("i", [_UNSET]) * (len(text) + 2)
        path, best = self._walk(text, chain, start, memo)
        tail_test = self._tests[chain].match
        final_chain = chain + 1 == len(self._guard_sources)
        for position in reversed(path):
            if best == _NO_END and (tail := tail_test(text, position)) is not None:
                if final_chain or (
                    self._best_end(text, chain + 1, tail.end(), memos) != _NO_END
                ):
                    best = position
            if memo is not None:
                memo[position] = best
        return best

    def _solve(self, text: str, start: int) -> list[int] | None:
        if not all(any(map(text.__contains__, cases)) for cases in self._mandatory):
            return None
        memos: list[array | None] = [None] * len(self._guard_sources)
        counts: list[int] = []
        position = start
        for chain in range(len(self._guards)):
            end = self._best_end(text, chain, position, memos)
            if end == _NO_END:
                return None
            counts.append(end - position)
            tail = self._tests[chain].match(text, end)
            position = end if tail is None else tail.end()
        return counts

    def _starts(self, text: str) -> tuple[int, ...]:
        if text.startswith(tuple(PATH_SEPARATORS)):
            return (1, 0) if self._separator_optional else (1,)
        return (0,) if self._separator_optional else ()

    def find(self, text: str) -> Iterator[re.Match]:
        for start in self._starts(text):
            counts = self._solve(text, start)
            if counts is not None:
                match = self._built(start, tuple(counts)).match(text)
                if match is not None:
                    yield match
                else:
                    yield from re.compile(self._source, self._flags).finditer(text)
                return


@lru_cache(maxsize=512)
def _row_for(source: str, flags: int) -> _LinearPathRow | None:
    split = row_pieces(source)
    return None if split is None else _LinearPathRow(flags, *split, source)


@lru_cache(maxsize=512)
def _flat_equivalent_for(source: str, flags: int) -> re.Pattern | None:
    flat = flattened(source)
    return None if flat == source else re.compile(flat, flags)


def linear_path_finder(
    pattern: re.Pattern,
) -> Callable[[str], Iterator[re.Match]] | None:
    row = _row_for(pattern.pattern, pattern.flags)
    if row is not None:
        return row.find
    flat = _flat_equivalent_for(pattern.pattern, pattern.flags)
    return None if flat is None else flat.finditer


def linear_path_cache_stats() -> CacheStats:
    rows, flat = _row_for.cache_info(), _flat_equivalent_for.cache_info()
    return build_cache_stats(
        rows.hits + flat.hits,
        rows.misses + flat.misses,
        0,
        rows.currsize + flat.currsize,
        (rows.maxsize or 0) + (flat.maxsize or 0),
    )
