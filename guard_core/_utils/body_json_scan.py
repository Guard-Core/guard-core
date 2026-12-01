import json
import re
import sys
from typing import TYPE_CHECKING, Literal

from guard_core._utils.detection_config import _categories_without
from guard_core._utils.detection_scan import (
    _body_field_category_skips,
    _json_depth_cap_value,
    _scan_component_name,
    _skip_counter,
    _warn_json_depth_cap_reached_once,
)
from guard_core._utils.exclusion_paths import (
    _compile_exclusion_paths,
    _ExclusionNode,
)
from guard_core._utils.json_nesting import MAX_JSON_PARSE_DEPTH, _nests_deeper_than
from guard_core._utils.logging_utils import (
    _redact_sensitive_json,
    _sanitize_for_reporting,
)
from guard_core._utils.scan_remainder import (
    _body_remainder_display,
    _scan_surface_remainder,
    _SurfaceRemainder,
)
from guard_core._utils.sensitive_names import mask_name_shapes, name_is_sensitive
from guard_core._utils.source_path_shapes import (
    SHAPE_KEYS,
    BenignShapePath,
    BenignShapePaths,
    benign_shape_grants,
    benign_shape_keys,
    enter_benign_shape,
    leave_benign_shape,
    mark_benign_shape,
    mark_benign_shape_path,
)
from guard_core.handlers._suspatterns_sources import _EMBEDDED_JSON_LEAF_CONTEXT_SUFFIX

if TYPE_CHECKING:
    from guard_core.handlers.suspatterns_handler import SusPatternsManager

_EntryFrame = tuple[Literal["entry"], object, object, int, bool, _ExclusionNode | None]
_ValueFrame = tuple[Literal["value"], object, str, int, bool, _ExclusionNode | None]
_Frame = _EntryFrame | _ValueFrame
_CleanSignature = tuple[object, ...]


class _RepeatedKey(str):
    """A key an object repeated: equal to no other key, so the dict keeps it.

    ``json.loads`` keeps only the last value of a repeated key, so a backend that
    keeps the first one would receive a payload the walk never saw.
    """

    __slots__ = ()

    def __eq__(self, other: object) -> bool:
        return self is other

    def __hash__(self) -> int:
        return id(self)


def _json_object_with_every_pair(pairs: list[tuple[str, object]]) -> dict[str, object]:
    merged = dict(pairs)
    if len(merged) == len(pairs):
        return merged
    every_pair: dict[str, object] = {}
    for key, value in pairs:
        every_pair[_RepeatedKey(key) if key in every_pair else key] = value
    return every_pair


_MONGO_OPERATOR_KEY_RE = re.compile(
    r"^\$(?:ne|gt|gte|lt|lte|eq|in|nin|nor|and|or|not|all|size|exists|type|"
    r"mod|options|where|regex|expr|function|elemMatch)$"
)


def _mongo_operator_key_hit(key_str: str) -> tuple[bool, str, list[dict]]:
    threat = {
        "type": "regex",
        "pattern": _MONGO_OPERATOR_KEY_RE.pattern,
        "match": _sanitize_for_reporting(key_str),
        "position": 0,
        "category": "nosql",
    }
    return (
        True,
        f"JSON operator key '{key_str}': matched pattern "
        f"'{_MONGO_OPERATOR_KEY_RE.pattern}'",
        [threat],
    )


async def _scan_json_dict_entry_key(
    key: object,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    context: str = "request_body",
    redact_keys: bool = False,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    key_str = str(key)
    if _MONGO_OPERATOR_KEY_RE.match(key_str):
        return _mongo_operator_key_hit(key_str)
    key_display = "[REDACTED]" if redact_keys else key_str
    name_hit = await _scan_component_name(
        key_str,
        f"{context}:{key_display}",
        f"JSON key '{key_display}'",
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        content_preview="[REDACTED]" if redact_keys else None,
        patterns=patterns,
    )
    if name_hit[0]:
        shown = "[REDACTED]" if redact_keys else mask_name_shapes(key_str)
        return True, f"JSON key '{shown}': {name_hit[1]}", name_hit[2]
    return False, "", []


async def _scan_capped_json_subtree(
    value: object,
    key_label: str,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    context: str = "request_body",
    preview_override: str | None = None,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    from guard_core._utils.body_content_scan import _scan_body_field

    _warn_json_depth_cap_reached_once(client_ip, patterns)
    serialized = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
    redacted = _redact_sensitive_json(
        value, sensitive_params, sensitive_body_fields, _json_depth_cap_value()
    )
    display = json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
    return await _scan_body_field(
        serialized,
        key_label,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        display=display,
        context=context,
        preview_override=preview_override,
        scan_embedded_json=False,
        patterns=patterns,
    )


def _push_dict_entries(
    current: dict[str, object],
    label: str,
    depth: int,
    redact: bool,
    stack: list[_Frame],
    node: _ExclusionNode | None,
) -> None:
    children = node.children if node is not None else None
    in_shape = (
        frozenset()
        if SHAPE_KEYS.isdisjoint(current)
        else benign_shape_keys(current, label)
    )
    grants = benign_shape_grants(current, label) if in_shape else {}
    for key, item in reversed(list(current.items())):
        stack.append(
            (
                "entry",
                key,
                mark_benign_shape(item, grants[key]) if key in in_shape else item,
                depth,
                redact,
                children.get(str(key).lower()) if children else None,
            )
        )


def _push_list_items(
    current: list[object],
    label: str,
    depth: int,
    redact: bool,
    stack: list[_Frame],
    node: _ExclusionNode | None,
) -> None:
    element = node.item if node is not None else None
    if element is not None and element.excluded:
        return
    in_shape = current.grants if type(current) is BenignShapePaths else None
    for item in reversed(current):
        stack.append(
            (
                "value",
                mark_benign_shape_path(item, in_shape)
                if in_shape is not None and isinstance(item, str)
                else item,
                label,
                depth + 1,
                redact,
                element,
            )
        )


async def _scan_json_container_frame(
    current: dict[str, object] | list[object],
    label: str,
    depth: int,
    redact: bool,
    max_depth: int,
    stack: list[_Frame],
    node: _ExclusionNode | None,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    context: str = "request_body",
    preview_override: str | None = None,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    if depth >= max_depth:
        capped_preview = (
            preview_override
            if preview_override is not None
            else ("[REDACTED]" if redact else None)
        )
        hit = await _scan_capped_json_subtree(
            current,
            label,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context,
            capped_preview,
            sensitive_params,
            patterns=patterns,
        )
        return hit if hit[0] else None
    if isinstance(current, dict):
        _push_dict_entries(current, label, depth, redact, stack, node)
    else:
        _push_list_items(current, label, depth, redact, stack, node)
    return None


async def _scan_json_entry_frame(
    key: object,
    item: object,
    depth: int,
    redact: bool,
    stack: list[_Frame],
    node: _ExclusionNode | None,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    context: str = "request_body",
    redact_keys: bool = False,
    key_known_clean: bool = False,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    key_str = str(key)
    key_categories = enabled_categories
    if node is not None:
        if node.excluded:
            return None
        if node.skips is not None:
            key_categories = _categories_without(enabled_categories, node.skips)
    key_result = (
        (False, "", [])
        if key_known_clean
        else await _scan_json_dict_entry_key(
            key,
            key_categories,
            client_ip,
            correlation_id,
            log_level,
            context,
            redact_keys,
            patterns=patterns,
        )
    )
    if key_result[0]:
        return key_result
    own_redact = redact or name_is_sensitive(key_str, sensitive_body_fields)
    stack.append(("value", item, key_str, depth + 1, own_redact, node))
    return None


def _walk_limits(context: str) -> tuple[int, set[_CleanSignature] | None]:
    # An embedded value is bounded by the parser depth check before it is walked, so
    # its walk has no depth cap of its own and remembers what it scanned clean.
    if context.endswith(_EMBEDDED_JSON_LEAF_CONTEXT_SUFFIX):
        return sys.maxsize, set()
    return _json_depth_cap_value(), None


def _clean_signature(
    clean: set[_CleanSignature] | None,
    frame: _Frame,
) -> tuple[_CleanSignature | None, bool]:
    # A key or a leaf an embedded walk already scanned clean gives the same verdict
    # again, so a nested value repeating one key per level is scanned once.
    if clean is None:
        return None, False
    signature = _signature_of_frame(frame)
    return signature, signature in clean


def _signature_of_frame(frame: _Frame) -> _CleanSignature | None:
    # The categories a path skips are part of the verdict, so a key or a leaf scanned
    # clean under a skip is not clean for the same text at a path with no skip.
    node = frame[5]
    skips = node.skips if node is not None else None
    if frame[0] == "entry":
        if node is not None and node.excluded:
            return None
        return ("key", str(frame[1]), skips)
    first = frame[1]
    if isinstance(first, dict | list):
        return None
    return (
        "leaf",
        str(first),
        frame[2],
        first.grants if type(first) is BenignShapePath else None,
        skips,
    )


def _json_skipped_text(frame: _Frame) -> str:
    first = frame[1]
    node = frame[5]
    if frame[0] != "entry" and node is not None and node.skips is not None:
        # a field with skipped categories stands for its name, as its entry did
        return str(frame[2])
    if frame[0] != "entry" and isinstance(first, dict | list):
        return json.dumps(first, separators=(",", ":"), ensure_ascii=False)
    return str(first)


async def _scan_json_value_without_skipped_categories(
    value: object,
    label: str,
    redact: bool,
    node: _ExclusionNode,
    skipped: frozenset[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str],
    context: str,
    redact_keys: bool,
    sensitive_params: frozenset[str],
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    hit = await _scan_json_walk(
        value,
        label,
        node.without_skips(),
        _categories_without(enabled_categories, skipped),
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        context=context,
        preview_override="[REDACTED]" if redact else None,
        redact_keys=redact_keys,
        sensitive_params=sensitive_params,
        patterns=patterns,
    )
    return hit if hit[0] else None


async def _scan_json_frame(
    frame: _Frame,
    max_depth: int,
    stack: list[_Frame],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str],
    context: str,
    preview_override: str | None,
    redact_keys: bool,
    sensitive_params: frozenset[str],
    key_known_clean: bool = False,
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]] | None:
    from guard_core._utils.body_content_scan import _scan_body_field

    if frame[0] == "entry":
        _, key, item, depth, redact, node = frame
        return await _scan_json_entry_frame(
            key,
            item,
            depth,
            redact,
            stack,
            node,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context,
            redact_keys,
            key_known_clean,
            sensitive_params,
            patterns=patterns,
        )
    _, first, label, depth, redact, node = frame
    if node is not None and node.skips is not None:
        return await _scan_json_value_without_skipped_categories(
            first,
            label,
            redact,
            node,
            node.skips,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context,
            redact_keys,
            sensitive_params,
            patterns=patterns,
        )
    if isinstance(first, dict | list):
        return await _scan_json_container_frame(
            first,
            label,
            depth,
            redact,
            max_depth,
            stack,
            node,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context,
            preview_override,
            sensitive_params,
            patterns=patterns,
        )
    leaf_preview = (
        preview_override
        if preview_override is not None
        else ("[REDACTED]" if redact else None)
    )
    shape_token = (
        enter_benign_shape(first.grants) if type(first) is BenignShapePath else None
    )
    try:
        scalar_hit = await _scan_body_field(
            str(first),
            label,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context=context,
            preview_override=leaf_preview,
            sensitive_params=sensitive_params,
            patterns=patterns,
        )
    finally:
        if shape_token is not None:
            leave_benign_shape(shape_token)
    return scalar_hit if scalar_hit[0] else None


async def _scan_json_walk(
    value: object,
    key_label: str,
    root: _ExclusionNode | None,
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    context: str = "request_body",
    preview_override: str | None = None,
    redact_keys: bool = False,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    max_depth, clean = _walk_limits(context)
    stack: list[_Frame] = [("value", value, key_label, 1, False, root)]
    remainder = _SurfaceRemainder()
    skips = _skip_counter()
    while stack:
        frame = stack.pop()
        signature, known_clean = _clean_signature(clean, frame)
        if known_clean and frame[0] == "value":
            continue
        skipped_before = skips.count
        hit = await _scan_json_frame(
            frame,
            max_depth,
            stack,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            context,
            preview_override,
            redact_keys,
            sensitive_params,
            known_clean,
            patterns=patterns,
        )
        if hit is not None:
            return hit
        if skips.count != skipped_before:
            remainder.add(_json_skipped_text(frame), frame[0] != "entry" and frame[4])
        elif clean is not None and signature is not None:
            clean.add(signature)
    if not remainder:
        return False, "", []
    return await _scan_surface_remainder(
        remainder,
        "\n",
        "request_body",
        "Remaining request body",
        client_ip,
        correlation_id,
        log_level,
        _body_remainder_display(sensitive_params, sensitive_body_fields),
        patterns=patterns,
    )


async def _scan_json_value(
    value: object,
    key_label: str,
    excluded_body_fields: set[str],
    enabled_categories: set[str] | None,
    client_ip: str,
    correlation_id: str,
    log_level: str | None,
    sensitive_body_fields: frozenset[str] = frozenset(),
    context: str = "request_body",
    preview_override: str | None = None,
    redact_keys: bool = False,
    sensitive_params: frozenset[str] = frozenset(),
    *,
    exclusion_paths: bool = True,
    patterns: "SusPatternsManager | None" = None,
) -> tuple[bool, str, list[dict]]:
    # A JSON embedded in a string value is not at the path the exclusions name, so
    # its walk scans every field (`exclusion_paths=False`).
    root = (
        _compile_exclusion_paths(excluded_body_fields, _body_field_category_skips.get())
        if exclusion_paths
        else None
    )
    return await _scan_json_walk(
        value,
        key_label,
        root,
        enabled_categories,
        client_ip,
        correlation_id,
        log_level,
        sensitive_body_fields,
        context,
        preview_override,
        redact_keys,
        sensitive_params,
        patterns=patterns,
    )


async def _scan_json_content(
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
) -> tuple[bool, str, list[dict]] | None:
    parsed_body = None
    if not _nests_deeper_than(raw_body, MAX_JSON_PARSE_DEPTH):
        try:
            parsed_body = json.loads(
                raw_body, object_pairs_hook=_json_object_with_every_pair
            )
        except Exception:
            parsed_body = None
    if isinstance(parsed_body, dict | list):
        return await _scan_json_value(
            parsed_body,
            "",
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params=sensitive_params,
            patterns=patterns,
        )
    return None
