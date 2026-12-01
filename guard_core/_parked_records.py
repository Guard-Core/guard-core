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
from collections.abc import Iterator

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


# The configs alive in the process, for the log helpers' fallback. Each index maps
# id(config) to a weak reference. A known config is found by identity
# (``reference() is config``) without the lock, so registering it again costs one
# lookup; a new one is appended in place under one lock, and dead references are
# dropped by rebinding ``entries`` to a fresh dict once it has doubled since the
# last prune, so an insert is O(1) amortized. A reader takes ``entries`` once and
# copies it with one C-level call, so nothing it iterates is ever deleted from
# under it. There is no weakref callback: one that took the lock would deadlock a
# collector pass that runs inside a locked section on the same thread. A
# SecurityConfig is unhashable, so the references are keyed by id, never held in a
# set.
_PRUNE_FLOOR = 64
_registry_lock = threading.Lock()


class _WeakIdentityIndex:
    __slots__ = ("entries", "prune_at")

    def __init__(self) -> None:
        self.entries: dict[int, weakref.ref[object]] = {}
        self.prune_at = _PRUNE_FLOOR

    def add(self, config: object) -> None:
        if self._holds(self.entries, config):
            return
        with _registry_lock:
            entries = self.entries
            if self._holds(entries, config):
                return
            entries[id(config)] = weakref.ref(config)
            if len(entries) > self.prune_at:
                self._prune()

    def __iter__(self) -> Iterator[weakref.ref[object]]:
        return iter(tuple(self.entries.values()))

    def __len__(self) -> int:
        return len(self.entries)

    @staticmethod
    def _holds(entries: dict[int, weakref.ref[object]], config: object) -> bool:
        held = entries.get(id(config))
        return held is not None and held() is config

    def _prune(self) -> None:
        alive = {
            key: reference
            for key, reference in tuple(self.entries.items())
            if reference() is not None
        }
        self.entries = alive
        self.prune_at = max(_PRUNE_FLOOR, 2 * len(alive))


_LIVE_CONFIGS = _WeakIdentityIndex()
# The live configs that ask, or once asked, for a truncated or hashed address, kept
# apart so that the common unscoped read (none of them) is one empty test. A reader
# re-reads each one's current mode, so a config switched back to full is skipped.
_PRIVATE_MODE_CONFIGS = _WeakIdentityIndex()
_PRIVATE_MODES = frozenset({"truncate", "hash"})
_unscoped_helpers_raise = False


def note_log_client_ip(config: object) -> None:
    """Record that ``config`` asks for a truncated or hashed address; called when
    the config is built or copied and whenever ``log_client_ip`` is assigned."""
    if getattr(config, "log_client_ip", "full") in _PRIVATE_MODES:
        _PRIVATE_MODE_CONFIGS.add(config)


def track_live_config(config: object) -> None:
    _LIVE_CONFIGS.add(config)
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
