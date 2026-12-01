import json
import logging
import re
from collections.abc import Callable, Mapping
from functools import lru_cache
from typing import Literal
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from guard_core.sync._utils import log_privacy as _log_privacy
from guard_core.sync._utils.block_events import fire_block_hook
from guard_core.sync._utils.ip_extraction import (
    UNKNOWN_CLIENT_IDENTITY,
    _canonicalize_ip,
)
from guard_core.sync._utils.log_privacy import (
    LogPrivacy,
    log_headers,
    log_ip,
    log_ip_text,
    log_request_url,
)
from guard_core.sync._utils.logging_utils import (
    _json_depth_cap_hit,
    _log_at_level,
    _logs_at_level,
    _redact_sensitive_json,
)
from guard_core.sync._utils.pair_redaction import (
    _bounded_percent_decode,
    _redact_pairs_in_text,
)
from guard_core.sync._utils.pair_value_scan import _QUOTE_CHARS
from guard_core.sync._utils.sensitive_names import (
    contains_credential_run,
    has_sensitive_name_token,
    mask_text_shapes,
    name_is_sensitive,
    value_is_email_or_secret_token,
)
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

_DEFAULT_SENSITIVE_LOG_HEADERS: frozenset[str] = frozenset(
    {"authorization", "proxy-authorization", "cookie", "x-api-key"}
)

_DEFAULT_SENSITIVE_LOG_FIELDS: frozenset[str] = frozenset(
    {
        "access_token",
        "refresh_token",
        "api_key",
        "apikey",
        "token",
        "password",
        "secret",
        "client_secret",
        "signature",
    }
)


@lru_cache(maxsize=64)
def _merge_sensitive_names(
    defaults: frozenset[str], extra: frozenset[str] | None
) -> frozenset[str]:
    if extra is None:
        return defaults
    return defaults | {name.lower() for name in extra}


def _merge_sensitive_log_headers(extra: frozenset[str] | None) -> frozenset[str]:
    return _merge_sensitive_names(_DEFAULT_SENSITIVE_LOG_HEADERS, extra)


def _resolve_json_depth_cap() -> int:
    from guard_core.sync._utils.detection_scan import _json_depth_cap_value

    return _json_depth_cap_value()


# json.loads skips exactly these; only an object or an array is ever redacted.
_JSON_WHITESPACE = " \t\n\r"


def _json_redact_text(
    text: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
) -> str | None:
    if not text.lstrip(_JSON_WHITESPACE).startswith(("{", "[")):
        return None
    try:
        parsed = json.loads(text)
        _json_depth_cap_hit.set(False)
        redacted = _redact_sensitive_json(
            parsed, sensitive, sensitive_body_fields, max_depth
        )
        if _json_depth_cap_hit.get():
            return "[REDACTED]"
        if redacted == parsed:
            return None
        return json.dumps(redacted, separators=(",", ":"), ensure_ascii=False)
    except RecursionError:
        return "[REDACTED]"
    except ValueError:
        return None


def _redact_json_or_pairs_segment(
    segment: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
    decoded: str | None = None,
) -> str:
    if decoded is None:
        decoded = _bounded_percent_decode(segment, unquote)
    redacted_text = _json_redact_text(
        decoded, sensitive, sensitive_body_fields, max_depth
    )
    if redacted_text is not None:
        return quote(redacted_text, safe="", errors="surrogatepass")
    return _redact_pairs_in_text(segment, sensitive, sensitive_body_fields, max_depth)


def _masked_when_shaped(redacted: str, decoded: str) -> str:
    """``redacted`` with credential runs, URL passwords and email addresses
    masked, decoding it again only when the already decoded source shows a
    credential run or an ``@``."""
    if contains_credential_run(decoded) or "@" in decoded:
        return mask_text_shapes(redacted)
    return redacted


def _redact_path_segment(
    segment: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
) -> str:
    proper, sep, rest = segment.partition(";")
    decoded_proper = _bounded_percent_decode(proper, unquote)
    redacted_proper = (
        "[REDACTED]"
        if value_is_email_or_secret_token(decoded_proper)
        else _redact_json_or_pairs_segment(
            proper, sensitive, sensitive_body_fields, max_depth, decoded_proper
        )
    )
    if not sep:
        return redacted_proper
    redacted_rest = _redact_json_or_pairs_segment(
        rest, sensitive, sensitive_body_fields, max_depth
    )
    return ";".join([redacted_proper, redacted_rest])


def _redact_whole_path_as_json(
    prefix: str,
    decoded: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
) -> str | None:
    redacted_text = _json_redact_text(
        decoded, sensitive, sensitive_body_fields, max_depth
    )
    return None if redacted_text is None else f"{prefix}{redacted_text}"


def _split_path_segments(path: str) -> list[str]:
    segments: list[str] = []
    current: list[str] = []
    quote_char = ""
    escaped = False
    for ch in path:
        if quote_char:
            current.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote_char:
                quote_char = ""
            continue
        if ch in _QUOTE_CHARS:
            quote_char = ch
            current.append(ch)
            continue
        if ch == "/":
            segments.append("".join(current))
            current = []
            continue
        current.append(ch)
    segments.append("".join(current))
    return segments


def _redact_sensitive_path(
    path: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
) -> str:
    prefix = "/" if path.startswith("/") else ""
    decoded = _bounded_percent_decode(path[len(prefix) :], unquote)
    whole = _redact_whole_path_as_json(
        prefix, decoded, sensitive, sensitive_body_fields, max_depth
    )
    redacted = (
        whole
        if whole is not None
        else "/".join(
            _redact_path_segment(segment, sensitive, sensitive_body_fields, max_depth)
            for segment in _split_path_segments(path)
        )
    )
    return _masked_when_shaped(redacted, decoded)


def _merge_sensitive_log_body_fields(extra: frozenset[str] | None) -> frozenset[str]:
    return _merge_sensitive_names(_DEFAULT_SENSITIVE_LOG_FIELDS, extra)


def _redact_sensitive_headers(
    headers: dict[str, str],
    sensitive_headers: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None = None,
    sensitive_params: frozenset[str] | None = None,
) -> dict[str, str]:
    sensitive = _merge_sensitive_log_headers(sensitive_headers)
    return {
        key: "[REDACTED]"
        if key.strip().lower() in sensitive or has_sensitive_name_token(key.strip())
        else redact_blob_for_display(
            value, sensitive_params, sensitive_body_fields, sensitive_headers
        )
        for key, value in headers.items()
    }


_URL_UNSAFE_CONTROL_TRANSLATION = str.maketrans({"\t": "%09", "\r": "%0D", "\n": "%0A"})


def _escape_url_unsafe_controls(url: str) -> str:
    if not any(ch in url for ch in "\t\r\n"):
        return url
    return url.translate(_URL_UNSAFE_CONTROL_TRANSLATION)


def _redact_netloc_password(netloc: str) -> str:
    if "@" not in netloc:
        return netloc
    userinfo, _, hostport = netloc.rpartition("@")
    if ":" not in userinfo:
        return netloc
    user, _, _ = userinfo.partition(":")
    return f"{user}:[REDACTED]@{hostport}"


def _redact_query_or_fragment(
    text: str,
    sensitive: frozenset[str],
    sensitive_body_fields: frozenset[str],
    max_depth: int,
) -> str:
    decoded = _bounded_percent_decode(text, unquote)
    return _masked_when_shaped(
        _redact_json_or_pairs_segment(
            text, sensitive, sensitive_body_fields, max_depth, decoded
        ),
        decoded,
    )


def redact_url_for_display(
    url: str,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None = None,
    sensitive_headers: frozenset[str] | None = None,
) -> str:
    escaped_url = _escape_url_unsafe_controls(url)
    parts = urlsplit(escaped_url)
    body_fields = _merge_sensitive_log_body_fields(sensitive_body_fields)
    sensitive = _merged_sensitive_names(
        sensitive_params, body_fields, sensitive_headers
    )
    max_depth = _resolve_json_depth_cap()
    redacted_path = _redact_sensitive_path(
        parts.path, sensitive, body_fields, max_depth
    )
    if (
        not parts.query
        and not parts.fragment
        and "@" not in parts.netloc
        and redacted_path == parts.path
    ):
        return escaped_url
    redacted_query = _redact_query_or_fragment(
        parts.query, sensitive, body_fields, max_depth
    )
    redacted_fragment = _redact_query_or_fragment(
        parts.fragment, sensitive, body_fields, max_depth
    )
    return urlunsplit(
        (
            parts.scheme,
            _redact_netloc_password(parts.netloc),
            redacted_path,
            redacted_query,
            redacted_fragment,
        )
    )


_redact_sensitive_query_params = redact_url_for_display


def redact_endpoint_for_display(
    value: str,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None = None,
    sensitive_headers: frozenset[str] | None = None,
) -> str:
    return redact_url_for_display(
        value, sensitive_params, sensitive_body_fields, sensitive_headers
    )


_XML_ELEMENT_RE = re.compile(r"<([A-Za-z_][\w.:-]*)>([^<]*)</\1>")


def _redact_xml_elements(text: str, sensitive: frozenset[str]) -> str:
    def _redact(match: re.Match[str]) -> str:
        name = match.group(1)
        if not name_is_sensitive(name, sensitive):
            return match.group(0)
        return f"<{name}>[REDACTED]</{name}>"

    return _XML_ELEMENT_RE.sub(_redact, text)


def _merged_sensitive_names(
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str],
    sensitive_headers: frozenset[str] | None = None,
) -> frozenset[str]:
    return (
        _merge_sensitive_names(_DEFAULT_SENSITIVE_LOG_FIELDS, sensitive_params)
        | sensitive_body_fields
        | _merge_sensitive_log_headers(sensitive_headers)
    )


def redact_blob_for_display(
    text: str,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None,
    sensitive_headers: frozenset[str] | None = None,
) -> str:
    max_depth = _resolve_json_depth_cap()
    body_fields = _merge_sensitive_log_body_fields(sensitive_body_fields)
    sensitive = _merged_sensitive_names(
        sensitive_params, body_fields, sensitive_headers
    )
    json_redacted = _json_redact_text(text, sensitive, body_fields, max_depth)
    decoded = text
    if json_redacted is None:
        decoded = _bounded_percent_decode(text)
        json_redacted = _json_redact_text(decoded, sensitive, body_fields, max_depth)
    elif "%" in text:
        decoded = _bounded_percent_decode(text)
    if json_redacted is not None:
        return _masked_when_shaped(json_redacted, decoded)
    xml_redacted = _redact_xml_elements(text, sensitive)
    return _masked_when_shaped(
        _redact_pairs_in_text(xml_redacted, sensitive, body_fields, max_depth),
        decoded,
    )


PREVIEW_REDACTION_WINDOW_CHARS = 4096
_XML_UNCLOSED_TAIL_RE = re.compile(r"<([A-Za-z_][\w.:-]*)>[^<]*\Z")


def _redact_xml_element_cut_by_the_window(text: str, sensitive: frozenset[str]) -> str:
    match = _XML_UNCLOSED_TAIL_RE.search(text)
    if match is None or not name_is_sensitive(match.group(1), sensitive):
        return text
    return f"{text[: match.start()]}<{match.group(1)}>[REDACTED]"


def redact_blob_preview_for_display(
    text: str,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None,
    sensitive_headers: frozenset[str] | None = None,
) -> str:
    redacted = redact_blob_for_display(
        text[:PREVIEW_REDACTION_WINDOW_CHARS],
        sensitive_params,
        sensitive_body_fields,
        sensitive_headers,
    )
    if len(text) <= PREVIEW_REDACTION_WINDOW_CHARS:
        return redacted
    sensitive = _merged_sensitive_names(
        sensitive_params,
        _merge_sensitive_log_body_fields(sensitive_body_fields),
        sensitive_headers,
    )
    return _redact_xml_element_cut_by_the_window(redacted, sensitive)


def redact_header_value_for_display(
    value: str,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None,
    sensitive_headers: frozenset[str] | None = None,
) -> str:
    if not value:
        return value
    return redact_blob_for_display(
        value, sensitive_params, sensitive_body_fields, sensitive_headers
    )


def _route_secret_header_names(request: SyncGuardRequest) -> frozenset[str]:
    route_config = getattr(request.state, "route_config", None)
    names: set[str] = set()
    api_key_header = getattr(route_config, "api_key_header", None)
    if isinstance(api_key_header, str):
        names.add(api_key_header.strip().lower())
    required_headers = getattr(route_config, "required_headers", None)
    if isinstance(required_headers, Mapping):
        names.update(str(name).strip().lower() for name in required_headers)
    return frozenset(names)


def _extract_request_context(
    request: SyncGuardRequest,
    sensitive_headers: frozenset[str] | None,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None = None,
    privacy: LogPrivacy | None = None,
) -> dict[str, object]:
    cached_ip = getattr(request.state, "client_ip", None)
    if cached_ip:
        client_ip = cached_ip
    elif request.client_host:
        client_ip = _canonicalize_ip(request.client_host, config=privacy)
    else:
        client_ip = UNKNOWN_CLIENT_IDENTITY

    return {
        "client_ip": log_ip(client_ip, privacy),
        "method": request.method,
        "url": log_request_url(
            _redact_sensitive_query_params(
                request.url_full,
                sensitive_params,
                sensitive_body_fields,
                sensitive_headers,
            ),
            privacy,
        ),
        "headers": log_headers(
            request.headers,
            lambda: _redact_sensitive_headers(
                dict(request.headers),
                _merge_sensitive_names(
                    _merge_sensitive_log_headers(sensitive_headers),
                    _route_secret_header_names(request),
                ),
                sensitive_body_fields,
                sensitive_params,
            ),
            privacy,
        ),
    }


def _build_log_message_for_request(context: dict[str, object]) -> tuple[str, str]:
    message = "Request from"
    details = f"{message} {context['client_ip']}: {context['method']} {context['url']}"
    reason_message = f"Headers: {context['headers']}"
    return details, reason_message


def _build_log_message_for_suspicious(
    context: dict[str, object], reason: str, passive_mode: bool, trigger_info: str
) -> tuple[str, str]:
    if passive_mode:
        label = "Penetration attempt" if trigger_info else "Suspicious activity"
        message = f"[PASSIVE MODE] {label} detected from"
        details = (
            f"{message} {context['client_ip']}: {context['method']} {context['url']}"
        )

        if trigger_info:
            reason_message = f"Trigger: {trigger_info} - Headers: {context['headers']}"
        else:
            reason_message = f"Reason: {reason} - Headers: {context['headers']}"
    else:
        message = "Suspicious activity detected from"
        details = (
            f"{message} {context['client_ip']}: {context['method']} {context['url']}"
        )
        reason_message = f"Reason: {reason} - Headers: {context['headers']}"

    return details, reason_message


def _build_log_message_generic(
    context: dict[str, object], log_type: str, reason: str
) -> tuple[str, str]:
    message = f"{log_type.capitalize()} from"
    details = f"{message} {context['client_ip']}: {context['method']} {context['url']}"
    reason_message = f"Details: {reason} - Headers: {context['headers']}"
    return details, reason_message


def _dispatch_block_hook(
    request: SyncGuardRequest,
    log_type: str,
    check_name: str | None,
    reason: str,
    trigger_info: str,
    passive_mode: bool,
    on_block: Callable[[SyncGuardRequest, dict[str, object]], object] | None,
    sensitive_params: frozenset[str] | None,
    sensitive_body_fields: frozenset[str] | None,
    sensitive_headers: frozenset[str] | None = None,
) -> None:
    if log_type != "suspicious":
        return
    if not passive_mode:
        request.state._guard_block_stash = {
            "reason": reason,
            "trigger_info": trigger_info,
        }
        return
    fire_block_hook(
        on_block,
        request,
        check_name or "",
        reason,
        trigger_info,
        True,
        None,
        sensitive_params,
        sensitive_body_fields,
        sensitive_headers,
    )


def log_activity(
    request: SyncGuardRequest,
    logger: logging.Logger,
    log_type: str = "request",
    reason: str = "",
    passive_mode: bool = False,
    trigger_info: str = "",
    level: Literal["INFO", "DEBUG", "WARNING", "ERROR", "CRITICAL"] | None = "WARNING",
    check_name: str | None = None,
    muted_check_logs: frozenset[str] | None = None,
    on_block: Callable[[SyncGuardRequest, dict[str, object]], object] | None = None,
    sensitive_headers: frozenset[str] | None = None,
    sensitive_params: frozenset[str] | None = None,
    sensitive_body_fields: frozenset[str] | None = None,
    log_reason: str | None = None,
    config: object | None = None,
) -> None:
    _dispatch_block_hook(
        request,
        log_type,
        check_name,
        reason,
        trigger_info,
        passive_mode,
        on_block,
        sensitive_params,
        sensitive_body_fields,
        sensitive_headers,
    )
    if level is None:
        return
    if (
        check_name is not None
        and muted_check_logs is not None
        and check_name in muted_check_logs
    ):
        return
    if not _logs_at_level(logger, level):
        return

    privacy = _log_privacy.log_privacy_of(config)
    context = _extract_request_context(
        request, sensitive_headers, sensitive_params, sensitive_body_fields, privacy
    )

    reason = log_ip_text(reason if log_reason is None else log_reason, privacy)
    trigger_info = log_ip_text(trigger_info, privacy)
    if log_type == "request":
        details, reason_message = _build_log_message_for_request(context)
    elif log_type == "suspicious":
        details, reason_message = _build_log_message_for_suspicious(
            context, reason, passive_mode, trigger_info
        )
    else:
        details, reason_message = _build_log_message_generic(context, log_type, reason)

    msg = f"{details} - {reason_message}"
    _log_at_level(logger, level, msg)
