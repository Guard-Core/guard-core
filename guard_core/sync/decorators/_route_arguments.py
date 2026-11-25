from ipaddress import ip_network
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from guard_core.sync._utils.time_window import minutes_of_day

BUILT_IN_AUTH_SCHEMES = ("bearer", "basic")


def canonical_auth_scheme(scheme: str) -> str:
    # RFC 9110 section 11.1: auth scheme names are case-insensitive.
    folded = scheme.lower()
    return folded if folded in BUILT_IN_AUTH_SCHEMES else scheme


def capitalized_scheme_note(route: str, declared: str, scheme: str) -> str:
    return (
        f"require_auth(type={declared!r}) on {route} uses the built-in {scheme!r} "
        "scheme, as HTTP auth scheme names are case-insensitive. Its verifier "
        "receives only the credential, as for "
        f"type={scheme!r}; guard-core 4.x handed it the whole Authorization "
        "header, so a verifier that parses that header must read the credential "
        f"instead. Write type={scheme!r} to say it plainly."
    )


def invalid_ip_entries(entries: list[str] | None) -> list[str]:
    invalid = []
    for entry in entries or []:
        try:
            ip_network(entry, strict=False)
        except ValueError:
            invalid.append(entry)
    return invalid


def invalid_time_of_day(value: str) -> bool:
    try:
        minutes_of_day(value)
    except ValueError:
        return True
    return False


def empty_time_window(start: str, end: str) -> bool:
    try:
        return minutes_of_day(start) == minutes_of_day(end)
    except ValueError:
        return False


def unknown_time_zone(name: str) -> bool:
    try:
        ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError, OSError):
        return True
    return False


def time_restriction_problems(restrictions: object) -> list[str]:
    if not isinstance(restrictions, dict):
        return [f"time_restrictions {restrictions!r} is not a dict."]
    problems = []
    for key in ("start", "end"):
        value = restrictions.get(key)
        if not isinstance(value, str) or invalid_time_of_day(value):
            problems.append(
                f"time_restrictions {key} {value!r} is not a valid HH:MM time."
            )
    zone = restrictions.get("timezone", "UTC")
    if not isinstance(zone, str) or unknown_time_zone(zone):
        problems.append(
            f"time_restrictions timezone {zone!r} is not a known IANA zone."
        )
    return problems
