import codecs
import contextlib
import functools
import os
import queue
import quopri
from email.message import Message
from email.utils import collapse_rfc2231_value
from typing import TYPE_CHECKING, NamedTuple, Protocol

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
    part: _MultipartPart, exclusion_key: str | None, label: str, payload: object
) -> list[tuple[str | None, str, str]]:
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
    """The content of a part whose Content-Disposition carries a filename parameter.

    The part's own Content-Type is the sender's word, so it never marks a file.
    """

    exclusion_key: str | None
    label: str
    value: str


def _carries_filename_parameter(part: _MultipartPart) -> bool:
    return any(
        key.lower() == "filename"
        for key, _value in part.get_params(header="content-disposition") or []
    )


def _part_content_entries(
    part: _MultipartPart, exclusion_key: str | None, label: str, filename: str | None
) -> list[tuple[str | None, str, str]]:
    payload = getattr(part, "_payload", None)
    content = _part_payload_entries(exclusion_key, label, filename, payload)
    content.extend(
        _quoted_printable_payload_entries(part, exclusion_key, label, payload)
    )
    if content and _carries_filename_parameter(part):
        return [_FilePartContent(*entry) for entry in content]
    return content


def _multipart_part_entries(part: _MultipartPart) -> list[tuple[str | None, str, str]]:
    entries: list[tuple[str | None, str, str]] = []
    name = part.get_param("name", header="content-disposition")
    filename = part.get_filename()
    exclusion_key = str(name) if name is not None else None
    label = exclusion_key if exclusion_key is not None else "file"
    filenames = [] if filename is None else [filename]
    header_entries = []
    for header_name, header_value in part.items():
        header_entries.append((exclusion_key, label, f"{header_name}: {header_value}"))
        lowered = header_value.lower()
        if header_name.lower() == "content-disposition" and (
            "filename*" in lowered or lowered.count("filename") > 1
        ):
            filenames = _further_filenames(part, filenames)
    for each_filename in filenames:
        sanitized_filename = each_filename.replace('"', "").replace("'", "")
        entries.append((exclusion_key, label, f'filename="{sanitized_filename}"'))
    entries.extend(header_entries)
    entries.extend(_part_content_entries(part, exclusion_key, label, filename))
    return entries


_DECODE_CHUNK_BYTES = 8192


class _HeaderThenBody:
    def __init__(self, header: str, body: str | bytes) -> None:
        self._buffered = header
        self._body = body if isinstance(body, str) else memoryview(body)
        self._offset = 0

    def read(self, size: int = -1, /) -> str:
        body = self._body
        end = len(body)
        while self._offset < end and (size < 0 or len(self._buffered) < size):
            stop = self._offset + _DECODE_CHUNK_BYTES
            if isinstance(body, str):
                self._buffered += body[self._offset : stop]
                self._offset = stop
            else:
                text, used = codecs.utf_8_decode(
                    body[self._offset : stop], "surrogateescape", stop >= end
                )
                self._buffered += text
                self._offset += used
        if size < 0:
            taken, self._buffered = self._buffered, ""
        else:
            taken, self._buffered = self._buffered[:size], self._buffered[size:]
        return taken


def _body_text(raw_body: str | bytes) -> str:
    if isinstance(raw_body, str):
        return raw_body
    return raw_body.decode("utf-8", errors="surrogateescape")


def _multipart_leaf_parts(
    raw_body: str | bytes, content_type: str
) -> list[Message] | None:
    from email.parser import Parser
    from email.policy import compat32

    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n"
    message = Parser(policy=compat32).parse(_HeaderThenBody(header, raw_body))
    if not message.is_multipart():
        return None
    return [part for part in message.walk() if not part.is_multipart()]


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
    from guard_core._utils.body_content_scan import _scan_blob_body

    parts = _multipart_text_parts(raw_body, content_type)
    if parts is None:
        return await _scan_blob_body(
            _body_text(raw_body),
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            force_redacted=True,
            patterns=patterns,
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
