from typing import TYPE_CHECKING

from guard_core.sync._utils.pattern_source_redaction import _redact_pattern_source

if TYPE_CHECKING:
    from guard_core.protocols.agent_protocol import JsonValue


def _build_threat_message(threat: dict[str, "JsonValue"]) -> str:
    if threat["type"] == "regex":
        return (
            f"Value matched pattern '{_redact_pattern_source(str(threat['pattern']))}'"
        )
    elif threat["type"] == "semantic":
        attack_type = threat.get("attack_type", "suspicious")
        score = threat.get("probability", threat.get("threat_score", 0))
        return f"Semantic attack: {attack_type} (score: {score:.2f})"
    elif threat["type"] == "pattern_timeout":
        return (
            f"Pattern exceeded scan time budget: "
            f"'{_redact_pattern_source(str(threat['pattern']))}'"
        )
    return "Threat detected"


def _build_threats_message(threats: list[dict[str, "JsonValue"]]) -> str:
    message = _build_threat_message(threats[0])
    if threats[0]["type"] == "pattern_timeout":
        return message
    timeout = next((t for t in threats[1:] if t["type"] == "pattern_timeout"), None)
    if timeout is None:
        return message
    return f"{message}; {_build_threat_message(timeout)}"
