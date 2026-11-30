import base64
import binascii
import codecs
import contextlib
import functools
import os
import queue
import quopri
import re
from collections.abc import Iterator
from email.errors import MultipartInvariantViolationDefect
from email.feedparser import FeedParser
from email.message import Message
from email.parser import Parser
from email.policy import Compat32
from email.utils import collapse_rfc2231_value
from typing import TYPE_CHECKING, NamedTuple, Protocol, cast

from guard_core._utils.detection_config import _DEFAULT_MAX_SCAN_VALUES
from guard_core._utils.detection_scan import (
    _MULTIPART_FILE_CONTENT_CONTEXT,
    _binary_island_min_run_length,
    _body_field_category_skips,
    _body_field_scan_categories,
    _scan_component_name,
    _scan_value_budget,
    _skip_counter,
)
from guard_core._utils.form_pairs import iter_form_pairs
from guard_core._utils.scan_remainder import (
    _body_remainder_display,
    _scan_surface_remainder,
    _SurfaceRemainder,
    _wire_pair,
)
from guard_core._utils.sensitive_names import mask_name_shapes, name_is_sensitive
from guard_core.detection_engine.binary_islands import (
    extract_binary_islands,
    value_is_binary_like,
)

if TYPE_CHECKING:
    from guard_core.handlers.suspatterns_handler import SusPatternsManager

_FORM_FIELD_CONTEXT = "request_body:form_field"
_MULTIPART_FIELD_CONTEXT = "request_body:multipart_field"


async def _scan_form_field(
    name: str,
    value: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str],
    sensitive_params: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    from guard_core._utils.body_content_scan import _scan_body_field

    name_hit = await _scan_component_name(
        name,
        "request_body",
        f"form field name '{name}'",
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        patterns=patterns,
    )
    if name_hit[0]:
        return (
            True,
            f"Form field name '{mask_name_shapes(name)}': {name_hit[1]}",
            name_hit[2],
        )
    hit = await _scan_body_field(
        value,
        name,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        context=_FORM_FIELD_CONTEXT,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    return hit if hit[0] else None


async def _scan_form_body(
    raw_body: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    remainder = _SurfaceRemainder()
    skips = _skip_counter()
    category_skips = _body_field_category_skips.get()
    for name, value in iter_form_pairs(raw_body):
        if name.lower() in excluded_body_fields:
            continue
        skipped_before = skips.count
        hit = await _scan_form_field(
            name,
            value,
            _body_field_scan_categories(name, enabled_categories)
            if category_skips
            else enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped_before:
            remainder.add(
                _wire_pair(name, value),
                name_is_sensitive(name, sensitive_body_fields),
                (name, value),
            )
    if not remainder:
        return False, "", []
    return await _scan_surface_remainder(
        remainder,
        "&",
        "request_body",
        "Remaining form fields",
        client_ip,
        correlation_id,
        log_level,
        _body_remainder_display(sensitive_params, sensitive_body_fields),
        patterns=patterns,
    )


def _island_payload_entries(
    exclusion_key: str | None, label: str, payload: str
) -> list[tuple[str | None, str, str]]:
    return [
        (exclusion_key, label, island)
        for island in extract_binary_islands(payload, _binary_island_min_run_length())
    ]


class _MultipartPart(Protocol):
    def get_param(self, param: str, /, *, header: str) -> object: ...

    def get_filename(self) -> str | None: ...

    def get_params(self, *, header: str) -> list[tuple[str, str]] | None: ...

    def items(self) -> list[tuple[str, str]]: ...


def _part_payload_entries(
    exclusion_key: str | None, label: str, filename: str | None, payload: object
) -> list[tuple[str | None, str, str]]:
    if not isinstance(payload, str):
        return []
    if filename is not None and value_is_binary_like(payload):
        return _island_payload_entries(exclusion_key, label, payload)
    if not payload:
        return []
    return [(exclusion_key, label, payload)]


def _quoted_printable_payload_entries(
    part: _MultipartPart,
    exclusion_key: str | None,
    label: str,
    payload: object,
    declared: bool | None = None,
) -> list[tuple[str | None, str, str]]:
    # A caller that already read the headers passes declared, so they are read once.
    if declared is None:
        declared = any(
            name.lower() == "content-transfer-encoding"
            and value.strip().lower() == "quoted-printable"
            for name, value in part.items()
        )
    if not declared or not isinstance(payload, str):
        return []
    decoded = quopri.decodestring(
        payload.encode("utf-8", errors="surrogateescape")
    ).decode("utf-8", errors="surrogateescape")
    return [] if decoded == payload else [(exclusion_key, label, decoded)]


def _further_filenames(part: _MultipartPart, filenames: list[str]) -> list[str]:
    for key, value in part.get_params(header="content-disposition") or []:
        if key.lower() == "filename":
            decoded = collapse_rfc2231_value(value).strip()
            if decoded not in filenames:
                filenames.append(decoded)
    return filenames


class _FilePartContent(NamedTuple):
    """The content of a part that gets v4.4.0's form of the response-splitting row.

    Its top-level part carries a filename parameter or no form-data name; the part's
    own Content-Type is the sender's word, so it never marks either.
    """

    exclusion_key: str | None
    label: str
    value: str


def _carries_filename_parameter(part: _MultipartPart) -> bool:
    return any(
        key.lower() == "filename"
        for key, _value in part.get_params(header="content-disposition") or []
    )


# Where a part's content gets only v4.4.0's form of the response-splitting row: the
# enclosing top-level part carries a filename (WP-M1b) or no form-data name (a part
# with no name never reaches the app). A named part keeps the full row whatever its
# Content-Type says.
_TOP_PART_ROW_ATTRIBUTE = "_top_part_gets_v440_row"


def _gets_v440_row(top_part: _MultipartPart) -> bool:
    return (
        _carries_filename_parameter(top_part)
        or top_part.get_param("name", header="content-disposition") is None
    )


def _part_content_entries(
    part: _MultipartPart,
    exclusion_key: str | None,
    label: str,
    filename: str | None,
    quoted_printable: bool | None = None,
) -> list[tuple[str | None, str, str]]:
    payload = getattr(part, "_payload", None)
    content = _part_payload_entries(exclusion_key, label, filename, payload)
    content.extend(
        _quoted_printable_payload_entries(
            part, exclusion_key, label, payload, quoted_printable
        )
    )
    inherited = getattr(part, _TOP_PART_ROW_ATTRIBUTE, None)
    if inherited is None:
        # a part with no name is the top-level part itself, whose name is the key
        inherited = exclusion_key is None or _carries_filename_parameter(part)
    if content and inherited:
        return [_FilePartContent(*entry) for entry in content]
    return content


def _declares_quoted_printable(lowered_name: str, lowered_value: str) -> bool:
    return (
        lowered_name == "content-transfer-encoding"
        and lowered_value.strip() == "quoted-printable"
    )


def _multipart_part_entries(part: _MultipartPart) -> list[tuple[str | None, str, str]]:
    entries: list[tuple[str | None, str, str]] = []
    name = part.get_param("name", header="content-disposition")
    filename = part.get_filename()
    exclusion_key = str(name) if name is not None else None
    label = exclusion_key if exclusion_key is not None else "file"
    filenames = [] if filename is None else [filename]
    header_entries = []
    quoted_printable = False
    for header_name, header_value in part.items():
        header_entries.append((exclusion_key, label, f"{header_name}: {header_value}"))
        lowered = header_value.lower()
        key = header_name.lower()
        if key == "content-disposition" and (
            "filename*" in lowered or lowered.count("filename") > 1
        ):
            filenames = _further_filenames(part, filenames)
        quoted_printable |= _declares_quoted_printable(key, lowered)
    for each_filename in filenames:
        sanitized_filename = each_filename.replace('"', "").replace("'", "")
        entries.append((exclusion_key, label, f'filename="{sanitized_filename}"'))
    entries.extend(header_entries)
    entries.extend(
        _part_content_entries(
            part,
            exclusion_key,
            label,
            filename,
            quoted_printable,
        )
    )
    return entries


# The 8 KiB email.parser reads a file in. A larger read holds that much more of the
# body in memory at once: 64 KiB raised the peak of a 20 KB upload by 14 KB, and of a
# 340 KB one by 72 KB, over what email.parser itself takes.
_DECODE_CHUNK_BYTES = 8192


class _HeaderThenBody:
    __slots__ = ("_body", "_buffered", "_offset")

    def __init__(self, header: str, body: str | bytes) -> None:
        self._buffered = header
        self._body = body if isinstance(body, str) else memoryview(body)
        self._offset = 0

    def read(self, size: int = -1, /) -> str:
        body = self._body
        end = len(body)
        while self._offset < end and (size < 0 or len(self._buffered) < size):
            # a sized read takes what it still needs (4 bytes at least, one whole
            # character), so a chunk is not cut twice
            step = _DECODE_CHUNK_BYTES if size < 0 else size - len(self._buffered)
            stop = self._offset + max(step, 4)
            if isinstance(body, str):
                self._buffered += body[self._offset : stop]
                self._offset = stop
            else:
                text, used = codecs.utf_8_decode(
                    body[self._offset : stop], "surrogateescape", stop >= end
                )
                self._buffered += text
                self._offset += used
        if size < 0 or len(self._buffered) <= size:
            taken, self._buffered = self._buffered, ""
        else:
            taken, self._buffered = self._buffered[:size], self._buffered[size:]
        return taken


def _body_text(raw_body: str | bytes) -> str:
    if isinstance(raw_body, str):
        return raw_body
    return raw_body.decode("utf-8", errors="surrogateescape")


# email.parser recurses once per nesting level, and a body nested past this many
# declarations is scanned as text instead. 800 is above the deepest nesting a real
# upload has and keeps every depth below it parsing as before; the interpreter's own
# limit (1000, about 880 levels under a 100-frame stack) sits above it.
_MULTIPART_MAX_NESTING = 800

_NESTED_DECLARATION = re.compile(
    r"(?<![^\r\n])[ \t]*content-type[ \t]*:"
    r"(?:[^\r\n]|(?:\r\n|\r|\n)[ \t])*?(?:multipart|message)",
    re.IGNORECASE,
)


# The same pattern over bytes: a binary upload is counted without a decoded copy.
_NESTED_DECLARATION_BYTES = re.compile(
    _NESTED_DECLARATION.pattern.encode(), re.IGNORECASE
)


def _nests_past_cap(text: str) -> bool:
    # Counts every Content-Type header that can start a nested parse, folded and
    # any boundary spelling included, so the count never falls below the parser's.
    return len(_NESTED_DECLARATION.findall(text)) > _MULTIPART_MAX_NESTING


_HEADER_BLANK_LINE = re.compile(r"(?:\r\n|\n|\r(?!\n)){2}")
_EOL_AT_END = re.compile(r"(?:\r\n|\r|\n)\Z")
_EOL_AFTER_LINE = re.compile(r"\r\n|\r|\n")
_MAYBE_CONTAINER = re.compile(r"multipart|message", re.IGNORECASE)
# Header lines that all hold a name and a colon, then the first Content-Type being a
# plain message/rfc822 with nothing folded after it: its type is known without a parse.
_PLAIN_MESSAGE_HEADERS = re.compile(
    r"(?:(?!content-type:)[!-9;-~]+:[^\r\n]*(?:\r\n|\r|\n))*"
    r"content-type:[ \t]*message/rfc822[ \t]*(?:\r\n|\r(?!\n)|\n|\Z)(?![ \t])",
    re.IGNORECASE,
)


class _TextHeadersPolicy(Compat32):
    # compat32 returns a Header for a value with surrogate-escaped bytes, and the
    # feedparser's get_content_type calls str() on it, which raises once a non-ASCII
    # character sits beside them. A value stays the text it was read as instead.
    def _sanitize_header(self, name: str, value: object) -> object:
        return value


_TEXT_HEADERS_POLICY = _TextHeadersPolicy()
_PARSER = Parser(policy=_TEXT_HEADERS_POLICY)  # stateless between calls


_DELIMITER_TAIL = re.compile(r"(--)?[ \t]*(?=\r\n|\r|\n|\Z)")


def _delimiter_lines(text: str, boundary: str) -> Iterator[tuple[int, int, bool]]:
    # Each line that is "--boundary", then an optional "--" and blanks, as (start, end,
    # closing). The boundary is found with str.find rather than a pattern compiled per
    # level: a body nested 300 levels deep would compile 300 patterns past the re cache.
    separator = "--" + boundary
    at = text.find(separator)
    while at != -1:
        if at == 0 or text[at - 1] in "\r\n":
            tail = _DELIMITER_TAIL.match(text, at + len(separator))
            if tail is not None:
                yield at, tail.end(), tail.group(1) is not None
        at = text.find(separator, at + 1)


def _level_parts(text: str, boundary: str) -> list[str] | None:
    # One flat pass over this level's delimiter lines, the way email.feedparser
    # splits a multipart body; a child part is returned as raw text, never parsed here.
    # Delimiter lines that follow an open delimiter directly, a close included, are
    # taken as one with it: the part starts at the first line that is not a delimiter.
    parts: list[str] = []
    content_start: int | None = None
    for start, end, closing in _delimiter_lines(text, boundary):
        if content_start is None:
            if closing:
                return None  # a close delimiter before any open one: no start boundary
        elif start > content_start:
            parts.append(text[content_start:start])
            if closing:
                return parts
        line_end = _EOL_AFTER_LINE.match(text, end)
        content_start = line_end.end() if line_end else end
    if content_start is None:
        return None
    # the unclosed last part keeps its text, as feedparser keeps it
    parts.append(text[content_start:])
    return parts


def _leaf_text(chunk: str, maintype: str, keep_eol: bool = False) -> str:
    # email.feedparser takes the line break before a boundary off a leaf's payload and
    # off nothing else: a part typed multipart that has no parts of its own keeps it,
    # and so does a status block, which no boundary follows.
    if maintype == "multipart" or keep_eol:
        return chunk
    return _EOL_AT_END.sub("", chunk, count=1)


_HEADER_BLOCK = re.compile(
    r"(?:(?:From |[!-9;-~]*:|[ \t])[^\r\n]*(?:\r\n|\r|\n|\Z))*(?:\r\n|\r|\n)?"
)
_BLANK_LINE = re.compile(r"(?:\A|(?<=\n)|(?<=\r)(?!\n))(?:\r\n|\r|\n)")


def _status_blocks(text: str) -> list[str]:
    # message/delivery-status is a run of header blocks, each its own message, that a
    # blank line ends; the line break after the last block does not start another and
    # stays with that block, as in the standard parser.
    blocks = _BLANK_LINE.split(text)
    if len(blocks) > 1 and not blocks[-1]:
        blocks.pop()
    return blocks


def _header_extent(chunk: str, in_digest: bool) -> tuple[int, int]:
    # Where a part's headers end and where its body begins. A part of a multipart/digest
    # with no Content-Type of its own is a message/rfc822, so its headers are found the
    # way email.feedparser finds them; any other part's first blank line is enough here.
    if in_digest:
        split = _HEADER_BLOCK.match(chunk)
        end = 0 if split is None else split.end()
        return end, end
    blank = _HEADER_BLANK_LINE.search(chunk)
    return (len(chunk), len(chunk)) if blank is None else (blank.start(), blank.end())


def _part_kind(
    head: Message, chunk: str, body_start: int, keep_eol: bool = False
) -> tuple[str, str | list[str]]:
    maintype = head.get_content_maintype()
    if head.get_content_type() == "message/delivery-status":
        return "blocks", _status_blocks(chunk[body_start:])
    if maintype == "message":
        return "message", chunk[body_start:]
    boundary = head.get_boundary() if maintype == "multipart" else None
    parts = None if boundary is None else _level_parts(chunk[body_start:], boundary)
    if parts is None:
        return ("hollow" if maintype == "multipart" else "leaf"), _leaf_text(
            chunk, maintype, keep_eol
        )
    return ("digest" if head.get_content_subtype() == "digest" else "container"), parts


def _classify_part(
    chunk: str,
    in_digest: bool = False,
    in_block: bool = False,
    keep_eol: bool = False,
) -> tuple[str, str | list[str]]:
    # Returns ("leaf" | "hollow", text), ("container" | "digest" | "blocks", child
    # parts) or ("message", inner text); only a leaf ever reaches email.parser, and a
    # message/* body is unwrapped in place. A status block is a message of its own, and
    # so is every part under it (in_block): their headers end where email.feedparser
    # ends them, not at a blank line, and their parts are walked like any part's, never
    # through Message.walk(). Only the last block has the line break before the
    # delimiter taken off (keep_eol is set for the others).
    headers_end, body_start = _header_extent(chunk, in_digest or in_block)
    if not in_digest and not _MAYBE_CONTAINER.search(chunk, 0, headers_end):
        return "leaf", _leaf_text(chunk, "text", keep_eol)
    if not in_digest and _PLAIN_MESSAGE_HEADERS.match(chunk, 0, headers_end):
        return "message", chunk[body_start:]
    head = _PARSER.parsestr(chunk[:headers_end] + "\r\n\r\n", headersonly=True)
    if in_digest:
        head.set_default_type("message/rfc822")
    return _part_kind(head, chunk, body_start, keep_eol)


def _without_closing_defect(leaf: Message, strip: bool) -> Message:
    if strip:
        # the standard parser adds this when it closes a whole parse, not to a part
        leaf.defects = [
            defect
            for defect in leaf.defects
            if not isinstance(defect, MultipartInvariantViolationDefect)
        ]
    return leaf


def _leaf_message(kind: str, text: str, row: bool | None) -> Message:
    leaf = _without_closing_defect(_PARSER.parsestr(text), kind == "hollow")
    if row is not None:
        setattr(leaf, _TOP_PART_ROW_ATTRIBUTE, row)
    return leaf


# Up to this many nested declarations email.feedparser parses exactly as it always has.
# It recurses once per level and needs about 250 levels on a 256 KiB thread (3.10
# crashes at 300), so 64 keeps a wide margin; deeper bodies go through the splitter.
_SHALLOW_NESTING = 64


_CONTENT_DISPOSITION = re.compile(
    r"^content-disposition[ \t]*:([^\r\n]*(?:(?:\r\n|\r|\n)[ \t][^\r\n]*)*)",
    re.IGNORECASE | re.MULTILINE,
)


# form-data with one quoted name and nothing else: the common field, read without a
# parse (no filename, and a name, so the full row).
_PLAIN_NAMED_FIELD = re.compile(
    r'[ \t]*form-data[ \t]*;[ \t]*name[ \t]*=[ \t]*"[^"\\\r\n]*"[ \t]*', re.IGNORECASE
)


def _top_part_row(chunk: str) -> bool:
    # Only the top-level part's own header block is read, and only its disposition
    # is parsed: no name and no filename means v4.4.0's row form for its content.
    blank = _HEADER_BLANK_LINE.search(chunk)
    disposition = _CONTENT_DISPOSITION.search(
        chunk, 0, len(chunk) if blank is None else blank.start()
    )
    if disposition is None:
        return True
    if _PLAIN_NAMED_FIELD.fullmatch(disposition.group(1)):
        return False
    probe = Message()
    probe["Content-Disposition"] = disposition.group(1).lstrip(" \t")
    return _gets_v440_row(probe)


# A level of the walk: the parts still to split, whether they are those of a digest,
# 0 for a part of the body, 1 for the blocks of a status part and 2 for a part under a
# block, and the row key of the top-level part the level belongs to.
_Level = tuple[list[str], bool, int, bool | None]
# what a part opened at a level (0, 1 or 2) opens below it: a status part opens blocks
_BLOCK_STATE_BELOW = {True: (1, 1, 1), False: (0, 2, 2)}


def _plain_block_leaf(chunk: str, last: bool, row: bool | None) -> Message | None:
    # a block that names no multipart or message type is one more leaf
    if _MAYBE_CONTAINER.search(chunk) is not None:
        return None
    kept = _EOL_AT_END.sub("", chunk, count=1) if last else chunk
    return _leaf_message("leaf", kept, row)


def _row_of_top_part(row: bool | None, top: bool, kind: str, chunk: str) -> bool | None:
    # a top-level part that holds parts (or a message) is the one whose key they take
    if row is None and top and kind not in ("leaf", "hollow"):
        return _top_part_row(chunk)
    return row


def _split_chunk(
    chunk: str, level: _Level, last: bool, top: bool
) -> tuple[Message | None, _Level | None]:
    # The leaf a part is, or the level of parts it opens; a message/* body is unwrapped
    # in place.
    _parts, in_digest, in_block, row = level
    while True:
        plain = _plain_block_leaf(chunk, last, row) if in_block == 1 else None
        if plain is not None:
            return plain, None
        kind, value = _classify_part(
            chunk, in_digest, in_block > 0, in_block == 1 and not last
        )
        row = _row_of_top_part(row, top, kind, chunk)
        if isinstance(value, list):
            value.reverse()
            return None, (
                value,
                kind == "digest",
                _BLOCK_STATE_BELOW[kind == "blocks"][in_block],
                row,
            )
        if kind != "message":
            return _leaf_message(kind, value, row), None
        chunk, in_digest, in_block = value, False, _BLOCK_STATE_BELOW[False][in_block]


def _split_leaf_parts(text: str, content_type: str) -> list[Message] | None:
    root = _PARSER.parsestr(f"Content-Type: {content_type}\r\n\r\n")
    boundary = root.get_boundary()
    if root.get_content_maintype() != "multipart" or boundary is None:
        return None
    top = _level_parts(text, boundary)
    if top is None:
        return None
    leaves: list[Message] = []
    # Each level's parts are taken off the end of a reversed list, so a part's text
    # is let go once it is split: only the levels still open hold theirs.
    top.reverse()
    stack: list[_Level] = [(top, root.get_content_subtype() == "digest", 0, None)]
    del top
    while stack:
        level = stack[-1]
        if not level[0]:
            stack.pop()
            continue
        chunk = level[0].pop()
        leaf, opened = _split_chunk(chunk, level, not level[0], len(stack) == 1)
        if opened is not None:
            stack.append(opened)
        if leaf is not None:
            leaves.append(leaf)
    return leaves


# A declaration needs at least 20 characters ("content-type:message"), so a body
# shorter than 65 of them cannot hold more than _SHALLOW_NESTING declarations.
_SHORTEST_DEEP_BODY = 20 * (_SHALLOW_NESTING + 1)


def _nests_past_shallow(raw_body: str | bytes) -> bool:
    # The matches are walked one at a time and stop at the 65th: none is kept. The
    # search is called by its interned name: finditer looks its scanner's "search" up
    # by a new string each call, and the type cache keeps that string alive.
    at = 0
    found = 0
    while found <= _SHALLOW_NESTING:
        match = (
            _NESTED_DECLARATION.search(raw_body, at)
            if isinstance(raw_body, str)
            else _NESTED_DECLARATION_BYTES.search(raw_body, at)
        )
        if match is None:
            return False
        at = match.end()
        found += 1
    return True


def _feed_header_then_body(header: str, body: str | bytes) -> Message:
    feeder = FeedParser(policy=_TEXT_HEADERS_POLICY)
    if len(body) < _DECODE_CHUNK_BYTES:
        # One chunk: no reader and no memoryview of the body is held while it parses,
        # which is what keeps a depth-65 body at or below the standard parser's peak.
        feeder.feed(header + _body_text(body))
        return feeder.close()
    # The standard feed's pieces (the body cut every 8 KiB, the header joined to the
    # first so every later piece ends where the standard feed's does), cut and decoded
    # in this one function and loop: a call per piece for the feeder and, on bytes, the
    # decoder, where _HeaderThenBody.read() makes about six more.
    if isinstance(body, str):
        feeder.feed(header + body[:_DECODE_CHUNK_BYTES])
        for at in range(_DECODE_CHUNK_BYTES, len(body), _DECODE_CHUNK_BYTES):
            feeder.feed(body[at : at + _DECODE_CHUNK_BYTES])
        return feeder.close()
    # a character the cut splits is carried into the next piece
    carry = b""
    view = memoryview(body)
    while view:
        window = view[:_DECODE_CHUNK_BYTES]
        view = view[_DECODE_CHUNK_BYTES:]
        piece = carry + window if carry else window
        text, used = codecs.utf_8_decode(piece, "surrogateescape", not view)
        feeder.feed(header + text)
        header = ""
        carry = bytes(piece[used:])
    return feeder.close()


def _leaves_of_top_level_parts(message: Message) -> list[Message]:
    leaves: list[Message] = []
    for top in cast("list[Message]", message.get_payload()):
        if top.is_multipart():
            row = top.get("Content-Disposition") is None or _gets_v440_row(top)
            for leaf in top.walk():
                if not leaf.is_multipart():
                    setattr(leaf, _TOP_PART_ROW_ATTRIBUTE, row)
                    leaves.append(leaf)
        else:
            leaves.append(top)
    return leaves


def _multipart_leaf_parts(
    raw_body: str | bytes, content_type: str
) -> list[Message] | None:
    try:
        if len(raw_body) >= _SHORTEST_DEEP_BODY and _nests_past_shallow(raw_body):
            return _split_leaf_parts(_body_text(raw_body), content_type)
        message = _feed_header_then_body(
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n", raw_body
        )
        if not message.is_multipart():
            return None
        return _leaves_of_top_level_parts(message)
    except RecursionError:
        return None


_MULTIPART_PARSE_SLOTS = 4


def _fresh_parse_slots() -> "queue.SimpleQueue[None]":
    slots: queue.SimpleQueue[None] = queue.SimpleQueue()
    for _ in range(_MULTIPART_PARSE_SLOTS):
        slots.put(None)
    return slots


_parse_slots = _fresh_parse_slots()


def _forget_the_parents_parse_slots() -> None:
    # A slot a parent thread held at fork time would stay taken in the child, whose
    # threads are gone, and shrink the number of parses the child may run at once.
    global _parse_slots
    _parse_slots = _fresh_parse_slots()


with contextlib.suppress(AttributeError):
    os.register_at_fork(after_in_child=_forget_the_parents_parse_slots)


def _multipart_text_parts(
    raw_body: str | bytes, content_type: str
) -> list[tuple[str | None, str, str]] | None:
    # The same four at a time that v4.4.0's shared regex pool put on concurrent scans:
    # a parse and the payload it builds is several times the body, so 64 uploads
    # parsing at once held 64 payloads, a slot-limited few hold only theirs.
    slots = _parse_slots
    slots.get()
    try:
        leaves = _multipart_leaf_parts(raw_body, content_type)
        if leaves is None:
            return None
        parts: list[tuple[str | None, str, str]] = []
        for part in leaves:
            parts.extend(_multipart_part_entries(part))
        return parts
    finally:
        slots.put(None)


def _multipart_field_values(
    raw_body: str, content_type: str
) -> list[tuple[str, str]] | None:
    leaves = _multipart_leaf_parts(raw_body, content_type)
    if leaves is None and _NESTED_DECLARATION.search(raw_body) is not None:
        # Past the cap no feedparser tree is built; the boundary walk finds each leaf.
        leaves = _split_leaf_parts(raw_body, content_type)
    if leaves is None:
        return None
    fields = []
    for part in leaves:
        name = part.get_param("name", header="content-disposition")
        payload = getattr(part, "_payload", None)
        if name is not None and isinstance(payload, str):
            fields.append((str(name), payload))
    return fields


async def _scan_multipart_part(
    exclusion_key: str | None,
    label: str,
    value: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    context: str = _MULTIPART_FIELD_CONTEXT,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    from guard_core._utils.body_content_scan import _scan_body_field

    if exclusion_key is not None and exclusion_key.lower() in excluded_body_fields:
        return None
    if exclusion_key is not None and _body_field_category_skips.get():
        enabled_categories = _body_field_scan_categories(
            exclusion_key, enabled_categories
        )
    name_hit = await _scan_component_name(
        label,
        "request_body",
        f"multipart field name '{label}'",
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        patterns=patterns,
    )
    if name_hit[0]:
        return (
            True,
            f"Multipart field name '{mask_name_shapes(label)}': {name_hit[1]}",
            name_hit[2],
        )
    hit = await _scan_body_field(
        value,
        label,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        context=context,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    if hit[0]:
        return hit
    return None


_PART_HEADER_BREAK = re.compile(r"\n\n")
_LINE_START_DELIMITER = re.compile(r"(?<![^\n])--")
_TRANSFER_ENCODING = re.compile(
    r"content-transfer-encoding[ \t]*:[ \t]*(base64|quoted-printable)", re.IGNORECASE
)


def _flat_transfer_decoded_parts(text: str) -> list[str]:
    # One flat split on every delimiter-like line, so no level recurses: a base64 or
    # quoted-printable part past the nesting cap is still decoded and scanned.
    decoded: list[str] = []
    lines = text.replace("\r\n", "\n").replace("\r", "\n")
    for segment in _LINE_START_DELIMITER.split(lines)[1:]:
        headers, payload = (_PART_HEADER_BREAK.split(segment, maxsplit=1) + [""])[:2]
        encoding = _TRANSFER_ENCODING.search(headers)
        if encoding is None:
            continue
        raw = payload.encode("utf-8", errors="surrogateescape")
        try:
            if encoding.group(1).lower() == "base64":
                raw = base64.b64decode(raw, validate=False)
            else:
                raw = quopri.decodestring(raw)
        except (binascii.Error, ValueError):
            continue
        decoded.append(raw.decode("utf-8", errors="surrogateescape"))
    return decoded


async def _scan_multipart_as_text(
    raw_body: str | bytes,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    patterns: "SusPatternsManager | None",
) -> tuple[bool, str, list[dict]]:
    # Its own coroutine, so the frame of _scan_multipart_body (alive for every
    # upload's whole parse) carries none of these locals.
    from guard_core._utils.body_content_scan import _scan_blob_body

    text = _body_text(raw_body)
    detected, trigger, threats = await _scan_blob_body(
        text,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        force_redacted=True,
        patterns=patterns,
    )
    if detected or not _nests_past_cap(text):
        return detected, trigger, threats
    for decoded in _flat_transfer_decoded_parts(text):
        decoded_hit = await _scan_blob_body(
            decoded,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            force_redacted=True,
            patterns=patterns,
        )
        if decoded_hit[0]:
            return decoded_hit
    return detected, trigger, threats


async def _scan_multipart_body_in_budget(
    raw_body: str | bytes,
    content_type: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    parts = _multipart_text_parts(raw_body, content_type)
    if parts is None:
        return await _scan_multipart_as_text(
            raw_body,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            patterns,
        )
    remainder = _SurfaceRemainder()
    file_remainder = _SurfaceRemainder()
    skips = _skip_counter()
    for entry in parts:
        exclusion_key, label, value = entry
        is_file_content = isinstance(entry, _FilePartContent)
        skipped_before = skips.count
        scan_part = (
            functools.partial(
                _scan_multipart_part, context=_MULTIPART_FILE_CONTENT_CONTEXT
            )
            if is_file_content
            else _scan_multipart_part
        )
        hit = await scan_part(
            exclusion_key,
            label,
            value,
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped_before:
            sensitive = name_is_sensitive(label, sensitive_body_fields)
            remainder.add(label, False)
            (file_remainder if is_file_content else remainder).add(value, sensitive)
    for skipped, context_kind in (
        (remainder, "request_body"),
        (file_remainder, _MULTIPART_FILE_CONTENT_CONTEXT),
    ):
        if skipped:
            block_hit = await _scan_surface_remainder(
                skipped,
                "\r\n",
                context_kind,
                "Remaining multipart parts",
                client_ip,
                correlation_id,
                log_level,
                _body_remainder_display(sensitive_params, sensitive_body_fields),
                patterns=patterns,
            )
            if block_hit[0]:
                return block_hit
    return False, "", []


async def _scan_multipart_body(
    raw_body: str | bytes,
    content_type: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    """A direct call is bounded by its own default scan budget."""
    with _scan_value_budget(_DEFAULT_MAX_SCAN_VALUES, patterns=patterns):
        return await _scan_multipart_body_in_budget(
            raw_body,
            content_type,
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )
