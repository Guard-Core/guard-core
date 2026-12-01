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

import threading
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


# The configs alive in the process, for the log helpers' fallback: an immutable tuple
# of weak references, replaced (never edited) under one lock when a config is built
# or its log_client_ip changes. A reader reads the name once and dereferences
# outside any lock, so nothing it iterates changes under it, and there is no weakref
# callback: a callback that took the lock would deadlock a collector pass that runs
# inside a locked section on the same thread. A SecurityConfig is unhashable, so the
# references are compared by identity, never held in a set.
_registry_lock = threading.Lock()
_LIVE_CONFIGS: "tuple[weakref.ref[object], ...]" = ()
# The live configs whose log_client_ip is truncate or hash, kept apart so that the
# common unscoped read (none of them) is one empty-tuple test.
_PRIVATE_MODE_CONFIGS: "tuple[weakref.ref[object], ...]" = ()
_PRIVATE_MODES = frozenset({"truncate", "hash"})
_unscoped_helpers_raise = False


def _alive_without(
    references: "tuple[weakref.ref[object], ...]", config: object
) -> "list[weakref.ref[object]]":
    return [r for r in references if (held := r()) is not None and held is not config]


def note_log_client_ip(config: object) -> None:
    """Record whether ``config`` asks for a truncated or hashed address; called when
    the config is built or copied and whenever ``log_client_ip`` is assigned."""
    global _PRIVATE_MODE_CONFIGS
    private = getattr(config, "log_client_ip", "full") in _PRIVATE_MODES
    with _registry_lock:
        kept = _alive_without(_PRIVATE_MODE_CONFIGS, config)
        if private:
            kept.append(weakref.ref(config))
        _PRIVATE_MODE_CONFIGS = tuple(kept)


def track_live_config(config: object) -> None:
    global _LIVE_CONFIGS
    with _registry_lock:
        kept = _alive_without(_LIVE_CONFIGS, config)
        kept.append(weakref.ref(config))
        _LIVE_CONFIGS = tuple(kept)
    note_log_client_ip(config)


def live_configs() -> list[object]:
    return [c for r in _LIVE_CONFIGS if (c := r()) is not None]


def live_config_count() -> int:
    return len(live_configs())


def raise_on_unscoped_log_helpers(enabled: bool) -> bool:
    """Test-only: with ``enabled`` a log helper that finds neither a config nor an
    app scope raises AssertionError. Returns the previous setting."""
    global _unscoped_helpers_raise
    previous, _unscoped_helpers_raise = _unscoped_helpers_raise, enabled
    return previous


def unscoped_log_helpers_raise() -> bool:
    return _unscoped_helpers_raise
