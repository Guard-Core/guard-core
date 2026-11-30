import json
import re
from collections.abc import Collection, Mapping
from functools import lru_cache

_PATH_TOKEN = re.compile(
    r'(?P<array>\[\])|\[(?P<quoted>"(?:[^"\\]|\\.)*")\]|(?P<dot>\.)|(?P<text>[^.\[]+|\[)'
)
_COMPILED_PATH_SETS = 64


class _ExclusionNode:
    """A field position a configured path passes through, read only once built.

    ``children`` follow an object key (lowercased), ``item`` follows every element
    of an array. ``excluded`` drops the whole field at this position; ``skips``
    drops only those categories for it.
    """

    __slots__ = ("children", "excluded", "item", "skips")

    def __init__(self) -> None:
        self.children: dict[str, _ExclusionNode] = {}
        self.item: _ExclusionNode | None = None
        self.excluded = False
        self.skips: frozenset[str] | None = None

    def without_skips(self) -> "_ExclusionNode":
        plain = _ExclusionNode()
        plain.children = self.children
        plain.item = self.item
        return plain


def _quoted_key(quoted: str) -> str:
    try:
        return str(json.loads(quoted, strict=False))
    except ValueError:
        return quoted[1:-1]


def _path_segments(path: str) -> list[str | None]:
    # shortcut: a `[` that opens neither `[]` nor `["..."]` stays a literal
    # character, so a flat name such as `proof[sig]` keeps naming that one key.
    segments: list[str | None] = []
    text: list[str] = []
    for token in _PATH_TOKEN.finditer(path):
        if token["text"] is not None:
            text.append(token["text"])
            continue
        if text:
            segments.append("".join(text).lower())
            text = []
        if token["array"] is not None:
            segments.append(None)
        elif token["quoted"] is not None:
            segments.append(_quoted_key(token["quoted"]).lower())
    if text:
        segments.append("".join(text).lower())
    return segments or [path.lower()]


def _node_at(root: _ExclusionNode, path: str) -> _ExclusionNode:
    node = root
    for segment in _path_segments(path):
        if segment is None:
            node.item = node.item or _ExclusionNode()
            node = node.item
        else:
            node = node.children.setdefault(segment, _ExclusionNode())
    return node


@lru_cache(maxsize=_COMPILED_PATH_SETS)
def _compiled_paths(
    excluded: frozenset[str], skips: frozenset[tuple[str, frozenset[str]]]
) -> _ExclusionNode:
    root = _ExclusionNode()
    for path in excluded:
        _node_at(root, path).excluded = True
    for path, categories in skips:
        _node_at(root, path).skips = categories
    return root


def _compile_exclusion_paths(
    excluded: Collection[str], skips: Mapping[str, frozenset[str]]
) -> _ExclusionNode | None:
    """The trie of the configured field paths; None when nothing is configured."""
    if not excluded and not skips:
        return None
    return _compiled_paths(frozenset(excluded), frozenset(skips.items()))
