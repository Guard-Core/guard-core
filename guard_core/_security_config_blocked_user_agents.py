import logging
from collections.abc import Callable

from pydantic import ValidationError

from guard_core._config_field_revalidators import _validate_str_list_field_value
from guard_core._utils.pattern_source_redaction import _SensitiveNameSets
from guard_core._utils.sensitive_names import masking_tracebacks

_drop_logger = masking_tracebacks(logging.getLogger("guard_core.models"))


def _validate_blocked_user_agents_structure(v: object) -> list[str]:
    return _validate_str_list_field_value(v, field_name="blocked_user_agents")


class _RedactedInput:
    def __init__(self, value: object) -> None:
        self._shown = f"<redacted {type(value).__name__}>"

    def __repr__(self) -> str:
        return self._shown


def _redact_invalid_blocked_user_agents_input(
    value: object, redact: Callable[[str], str]
) -> object:
    # Stand-in that fails the structure check the way the original does, so the
    # ValidationError carries redacted text as its input and nothing else changes.
    try:
        _validate_blocked_user_agents_structure(value)
    except ValueError:
        pass
    else:
        return value
    if not isinstance(value, list):
        return _RedactedInput(value)
    return [redact(p) if isinstance(p, str) else _RedactedInput(p) for p in value]


def _reject_redos_unsafe_blocked_user_agents(
    patterns: list[str], redaction_names: _SensitiveNameSets | None = None
) -> None:
    from guard_core._utils.detection_scan import _redact_pattern_source
    from guard_core._utils.user_agent_plan import refusal_of

    for pattern in patterns:
        refused = refusal_of(pattern)
        if refused is not None:
            raise ValueError(
                f"blocked_user_agents pattern rejected ({refused.kind}): "
                f"{_redact_pattern_source(pattern, redaction_names)!r} ({refused})"
            )


def _drop_refused_blocked_user_agents(
    patterns: list[str], redaction_names: _SensitiveNameSets | None
) -> list[str]:
    """The patterns the syntax accepts, with one warning for each one dropped
    (fail_on_misconfiguration=False keeps starting without it)."""
    from guard_core._utils.detection_scan import _redact_pattern_source
    from guard_core._utils.user_agent_plan import refusal_of

    kept: list[str] = []
    for pattern in patterns:
        refused = refusal_of(pattern)
        if refused is None:
            kept.append(pattern)
            continue
        _drop_logger.warning(
            "blocked_user_agents pattern dropped (%s): %r (%s). "
            "fail_on_misconfiguration=False keeps starting without it.",
            refused.kind,
            _redact_pattern_source(pattern, redaction_names),
            refused,
        )
    return kept


def _reject_redos_unsafe_blocked_user_agents_at_field(
    title: str, patterns: list[str], redaction_names: _SensitiveNameSets | None
) -> None:
    if not patterns:
        return
    from guard_core._utils.detection_scan import _redact_pattern_source

    try:
        _reject_redos_unsafe_blocked_user_agents(patterns, redaction_names)
    except ValueError as error:
        redacted = [_redact_pattern_source(p, redaction_names) for p in patterns]
        raise ValidationError.from_exception_data(
            title,
            [
                {
                    "type": "value_error",
                    "loc": ("blocked_user_agents",),
                    "input": redacted,
                    "ctx": {"error": error},
                }
            ],
            hide_input=True,
        ) from None


def _validate_blocked_user_agents_value(
    v: object,
    redaction_names: _SensitiveNameSets | None = None,
    *,
    drop_refused: bool = False,
) -> list[str]:
    patterns = _validate_blocked_user_agents_structure(v)
    if drop_refused:
        return _drop_refused_blocked_user_agents(patterns, redaction_names)
    _reject_redos_unsafe_blocked_user_agents(patterns, redaction_names)
    return patterns
