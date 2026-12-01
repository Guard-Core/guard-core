"""The records the engine parks on a SecurityConfig, and what a copy does with them.

A record parked on a config belongs to the app built from that config. A copy of
the config is another app, so it must not carry the record: it would route its
events and writes through the original app's handlers. The copy hooks of
SecurityConfig drop every name registered here. An adapter that parks a per-app
record of its own on the config registers its attribute name once.

It also keeps the weak registry of live configs that the log helpers fall back on
when a call has neither a config nor an app scope (``log_privacy``), and the
test-only switch that turns such a call into an AssertionError.
"""

import weakref

APP_SCOPE_RECORD = "_guard_app_scope"
APP_MANAGERS_RECORD = "_guard_app_managers"
PATTERN_MANAGER_RECORD = "_guard_pattern_manager"
BAN_THRESHOLD_CONTEXT_RECORD = "_guard_ban_threshold_context"
RELEASE_EPOCH_RECORD = "_guard_release_epoch"
PENDING_RULE_BASE_RECORD = "_guard_pending_rule_base"

_PER_APP_RECORDS: frozenset[str] = frozenset(
    {
        APP_SCOPE_RECORD,
        APP_MANAGERS_RECORD,
        PATTERN_MANAGER_RECORD,
        BAN_THRESHOLD_CONTEXT_RECORD,
        RELEASE_EPOCH_RECORD,
        PENDING_RULE_BASE_RECORD,
    }
)


def register_per_app_record(name: str) -> None:
    """Make a copy of a SecurityConfig drop the attribute ``name`` parked on it."""
    global _PER_APP_RECORDS
    _PER_APP_RECORDS = _PER_APP_RECORDS | {name}


def without_per_app_records(instance_dict: dict[str, object]) -> dict[str, object]:
    names = _PER_APP_RECORDS
    return {key: value for key, value in instance_dict.items() if key not in names}


# id(config) -> config, held weakly: a SecurityConfig is unhashable, so no WeakSet,
# and a dropped config leaves the registry with no pass of the collector's.
_LIVE_CONFIGS: "weakref.WeakValueDictionary[int, object]" = (
    weakref.WeakValueDictionary()
)
_unscoped_helpers_raise = False


# The live configs whose log_client_ip is truncate or hash, as plain weak
# references, so the common unscoped read (none of them) is one empty-dict test.
_PRIVATE_MODE_CONFIGS: "dict[int, weakref.ref[object]]" = {}
_PRIVATE_MODES = frozenset({"truncate", "hash"})


def note_log_client_ip(config: object) -> None:
    """Record whether ``config`` asks for a truncated or hashed address; called when
    the config is built or copied and whenever ``log_client_ip`` is assigned."""
    key = id(config)
    if getattr(config, "log_client_ip", "full") not in _PRIVATE_MODES:
        _PRIVATE_MODE_CONFIGS.pop(key, None)
        return

    def forget(dead: "weakref.ref[object]") -> None:
        if _PRIVATE_MODE_CONFIGS.get(key) is dead:
            del _PRIVATE_MODE_CONFIGS[key]

    _PRIVATE_MODE_CONFIGS[key] = weakref.ref(config, forget)


def track_live_config(config: object) -> None:
    _LIVE_CONFIGS[id(config)] = config
    note_log_client_ip(config)


def live_configs() -> list[object]:
    return list(_LIVE_CONFIGS.values())


def live_config_count() -> int:
    return len(_LIVE_CONFIGS)


def raise_on_unscoped_log_helpers(enabled: bool) -> bool:
    """Test-only: with ``enabled`` a log helper that finds neither a config nor an
    app scope raises AssertionError. Returns the previous setting."""
    global _unscoped_helpers_raise
    previous, _unscoped_helpers_raise = _unscoped_helpers_raise, enabled
    return previous


def unscoped_log_helpers_raise() -> bool:
    return _unscoped_helpers_raise
