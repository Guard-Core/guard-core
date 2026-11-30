"""The process-wide registry of the telemetry globals guard_core shares.

OpenTelemetry's global tracer and meter providers are set once per process, and logfire
is configured once per process, while guard_core has one handler per warm state and two
trees (async and sync) that can run in one process. Each global therefore has one
count, here, shared by every handler of either tree.

Hand-kept: scripts/unasync.py does not generate this module (it is in SKIP_SRC), and the
async and the sync handlers import this one module, so they see one registry.

Every read and write below runs with SHARED_TELEMETRY_LOCK held by the caller, which
covers the check, the join-or-claim (constructing and installing a provider, or
configuring logfire) and the count in one step. The lock is only taken from synchronous
code (start and stop bookkeeping) and never while awaiting.

A provider or configuration that guard installed stays registered at a count of 0, so
a later start of either tree joins it again instead of trying to claim the set-once
global. The last release flushes it and never shuts it down: OpenTelemetry cannot
install a second global provider after a shutdown, logfire's configuration stays marked
initialized after `logfire.shutdown()` (so a later start would join a pipeline that
drops its spans), and the SDKs shut their providers down at process exit.
"""

import threading

SHARED_TELEMETRY_LOCK = threading.Lock()


class SharedProvider:
    """Guard's own installation of one set-once global provider, and its users."""

    def __init__(self) -> None:
        self.provider: object | None = None
        # The metric reader guard added to the provider, None while it is removed.
        self.reader: object | None = None
        self.users = 0

    def add(self, provider: object, reader: object | None = None) -> None:
        self.provider = provider
        self.reader = reader
        self.users = 1

    def join(self, current: object) -> object | None:
        """The provider when `current` is guard's own, with one more user."""
        if self.provider is None or current is not self.provider:
            return None
        self.users += 1
        return self.provider

    def release(self, provider: object) -> bool:
        """True when `provider` is guard's own and this was its last user."""
        if provider is not self.provider:
            return False
        self.users = max(self.users - 1, 0)
        return self.users == 0


SHARED_TRACER_PROVIDER = SharedProvider()
SHARED_METER_PROVIDER = SharedProvider()

# logfire configurations guard applied, by the configuration object's id:
# (the configuration object, its users). An entry stays at a count of 0.
LOGFIRE_CONFIG_USERS: dict[int, tuple[object, int]] = {}


def join_logfire_config(config: object) -> bool:
    """Count one more user of `config` when guard applied it."""
    entry = LOGFIRE_CONFIG_USERS.get(id(config))
    if entry is None or entry[0] is not config:
        return False
    LOGFIRE_CONFIG_USERS[id(config)] = (config, entry[1] + 1)
    return True


def adopt_logfire_config(config: object) -> None:
    LOGFIRE_CONFIG_USERS[id(config)] = (config, 1)


def release_logfire_config(config: object) -> bool:
    """True when guard applied `config` and this was its last user."""
    entry = LOGFIRE_CONFIG_USERS.get(id(config))
    if entry is None or entry[0] is not config:
        return False
    users = max(entry[1] - 1, 0)
    LOGFIRE_CONFIG_USERS[id(config)] = (config, users)
    return users == 0
