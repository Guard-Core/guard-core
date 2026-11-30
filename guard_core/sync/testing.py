"""Helpers for test suites that share one ``SecurityDecorator`` across tests.

Not for runtime: nothing in the engine imports this module, and an application
must not call it while it serves requests.

A module-level decorator registers each route's rules once, when the module is
imported. A test suite that builds many apps on that decorator needs it back in
the state it had after that import, without the routes other tests decorated
and without what earlier requests added. Emptying the route table is not that:
the rules are stamped once, so an empty table silently turns every route rule
off.

``capture_post_decoration_state`` records the state after the import and
``restore_post_decoration_state`` returns to it.

A test app that sets a country rule, a cloud provider block or a rate limit per
country needs data the engine would download. Offline it fails closed
(``GeoDatabaseLoadError``, ``CloudRangesUnknownError``). ``offline_data_settings``
gives the two public settings that carry that data from memory.
"""

from __future__ import annotations

import copy
from collections.abc import Collection
from dataclasses import dataclass
from ipaddress import ip_network
from typing import TYPE_CHECKING, NamedTuple, TypedDict

from guard_core.sync._utils.sensitive_names import redacted_exception_text
from guard_core.sync.decorators.base import (
    _LIVE_DECORATORS,
    _ROUTE_ID_LOCK,
    _STAMPED_STRONG,
    _STAMPED_WEAK,
    BaseSecurityDecorator,
    RouteConfig,
    _GeoCountryLookup,
)

if TYPE_CHECKING:
    from guard_core.sync.handlers.ipban_handler import IPBanManager
    from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
    from guard_core.sync.protocols.cloud_ip_store_protocol import (
        SyncCloudIpStoreProtocol,
    )
    from guard_core.sync.protocols.geo_ip_protocol import SyncGeoIPHandler
    from guard_core.sync.protocols.redis_protocol import SyncRedisHandlerProtocol

__all__ = [
    "OfflineCloudIpStore",
    "OfflineDataSettings",
    "OfflineGeoIPHandler",
    "capture_post_decoration_state",
    "offline_data_settings",
    "restore_post_decoration_state",
]

# Class E space: no real client falls inside it, so no test request reads as cloud.
_UNROUTED_RANGE = "240.0.0.0/24"


class _Wiring(NamedTuple):
    agent: SyncAgentHandlerProtocol | None
    geo: _GeoCountryLookup | None
    tracker_redis: SyncRedisHandlerProtocol | None
    tracker_agent: SyncAgentHandlerProtocol | None
    ban_manager: IPBanManager | None


@dataclass(frozen=True)
class PostDecorationState:
    route_configs: dict[str, tuple[RouteConfig, dict[str, object]]]
    route_id_owner: dict[str, int]
    wiring: _Wiring


def _wiring(decorator: BaseSecurityDecorator) -> _Wiring:
    tracker = decorator.behavior_tracker
    return _Wiring(
        decorator.agent_handler,
        decorator.geo_ip_handler,
        tracker.redis_handler,
        tracker.agent_handler,
        tracker.bound_ban_manager,
    )


def _copy_of(
    state: dict[str, object], decorator: BaseSecurityDecorator
) -> dict[str, object]:
    # the revision counter is shared with the decorator, never copied
    revision = decorator._route_config_revision
    return copy.deepcopy(state, {id(revision): revision})


def capture_post_decoration_state(
    decorator: BaseSecurityDecorator,
) -> PostDecorationState:
    """Record the routes (with their rules and owners) the decorator holds now and
    what it is wired to. Call it once, after the decorated modules are imported
    and before any request or test app touches the decorator."""
    with _ROUTE_ID_LOCK:
        return PostDecorationState(
            route_configs={
                route_id: (config, _copy_of(config.__dict__, decorator))
                for route_id, config in decorator._route_configs.items()
            },
            route_id_owner=dict(decorator._route_id_owner),
            wiring=_wiring(decorator),
        )


def _forget_stamps_of_routes_added_since(
    decorator: BaseSecurityDecorator, kept: Collection[str]
) -> None:
    others = [d for d in _LIVE_DECORATORS if d is not decorator]
    for route_id in set(decorator._route_configs) - set(kept):
        if not any(route_id in other._route_configs for other in others):
            _STAMPED_WEAK.pop(route_id, None)
            _STAMPED_STRONG.pop(route_id, None)


def _restore_wiring(decorator: BaseSecurityDecorator, wiring: _Wiring) -> None:
    tracker = decorator.behavior_tracker
    decorator.agent_handler = wiring.agent
    decorator.geo_ip_handler = wiring.geo
    tracker.redis_handler = wiring.tracker_redis
    tracker.agent_handler = wiring.tracker_agent
    tracker.bound_ban_manager = wiring.ban_manager


def restore_post_decoration_state(
    decorator: BaseSecurityDecorator, state: PostDecorationState
) -> None:
    """Return the decorator to the state ``capture_post_decoration_state`` saw.

    Restored: the routes registered by then, each with the rules it had, their
    owners and stamped ids, and what the decorator was wired to (agent, geo
    handler, Redis, ban manager). Removed: routes decorated since, with their
    stamped ids. Cleared: the per-request state of the behavior tracker (usage
    and return-pattern counters, throttle trip markers, eviction samples). Kept:
    the config object, which the caller owns."""
    with _ROUTE_ID_LOCK:
        _forget_stamps_of_routes_added_since(decorator, state.route_configs)
        decorator._route_configs.clear()
        decorator._route_id_owner.clear()
        for route_id, (config, saved) in state.route_configs.items():
            config.__dict__.clear()
            config.__dict__.update(_copy_of(saved, decorator))
            decorator._route_configs[route_id] = config
        decorator._route_id_owner.update(state.route_id_owner)
        decorator._route_config_revision.bump()
    _restore_wiring(decorator, state.wiring)
    decorator.behavior_tracker.forget_tracked_requests()


class OfflineCloudIpStore:
    """A ``cloud_ip_store`` that holds one fixed snapshot for every provider.

    The engine adopts it at the first refresh, so the app never downloads ranges.
    ``ranges`` must not be empty (an empty snapshot reads as corrupt and is
    fetched again) and each entry must be a network, e.g. 10.0.0.5/32 (host bits
    set, as in 10.0.0.5/24, read as undecodable and are fetched again), so both
    raise ``ValueError`` here. The default is an unrouted range; pass the
    client's network to place that client inside every provider.
    """

    def __init__(self, ranges: Collection[str] = (_UNROUTED_RANGE,)) -> None:
        if not ranges:
            raise ValueError("OfflineCloudIpStore needs at least one network")
        for entry in ranges:
            try:
                ip_network(entry)
            except ValueError as error:
                raise ValueError(
                    f"OfflineCloudIpStore entry {entry!r} is not a network: "
                    f"{redacted_exception_text(error)}"
                ) from None
        self._ranges = frozenset(ranges)

    def get(self, provider: str) -> set[str] | None:
        return set(self._ranges)

    def set(self, provider: str, ranges: set[str], ttl: int | None = None) -> None:
        return None

    def clear(self) -> None:
        return None


class OfflineGeoIPHandler:
    """A ``geo_ip_handler`` that is always loaded and gives every IP ``country``.

    ``country=None`` answers "no country", which a ``whitelist_countries`` rule
    denies and a ``blocked_countries`` rule passes.
    """

    def __init__(self, country: str | None = None) -> None:
        self._country = country

    @property
    def is_initialized(self) -> bool:
        return True

    def initialize(self) -> None:
        return None

    def initialize_redis(self, redis_handler: SyncRedisHandlerProtocol) -> None:
        return None

    def initialize_agent(self, agent_handler: SyncAgentHandlerProtocol) -> None:
        return None

    def get_country(self, ip: str) -> str | None:
        return self._country

    def refresh(self) -> None:
        return None

    def close(self) -> None:
        return None


class OfflineDataSettings(TypedDict):
    geo_ip_handler: SyncGeoIPHandler
    cloud_ip_store: SyncCloudIpStoreProtocol


def offline_data_settings(country: str | None = None) -> OfflineDataSettings:
    """The two ``SecurityConfig`` settings that keep an app off the network.

    Use as ``SecurityConfig(**offline_data_settings(), ...)``. Not for runtime.
    """
    return {
        "geo_ip_handler": OfflineGeoIPHandler(country),
        "cloud_ip_store": OfflineCloudIpStore(),
    }
