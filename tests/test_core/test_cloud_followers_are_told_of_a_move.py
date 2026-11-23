import gc
import logging
import threading
import weakref
from collections.abc import Callable, Iterator
from unittest.mock import MagicMock, Mock

import pytest

from guard_core.core.checks.implementations.cloud_ip_refresh import CloudIpRefreshCheck
from guard_core.core.checks.implementations.cloud_provider import CloudProviderCheck
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import _cloud_followers
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers._cloud_followers import CloudFollower
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.models import SecurityConfig
from guard_core.testing import OfflineCloudIpStore

_PREFIX = "wp860:followers:"


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> Iterator[None]:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    yield
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()


def _config() -> SecurityConfig:
    return SecurityConfig.model_validate(
        {
            "enable_redis": True,
            "enable_agent": False,
            "lazy_init": False,
            "block_cloud_providers": set(),
            "redis_url": "redis://127.0.0.1:6538/4",
            "redis_prefix": _PREFIX,
        }
    )


async def _two_apps_on_the_default() -> tuple[SecurityConfig, SecurityConfig]:
    first, second = _config(), _config()
    await HandlerInitializer(config=first).initialize_redis_handlers()
    await HandlerInitializer(config=second).initialize_redis_handlers()
    assert cloud_handler_for(second) is cloud_handler_for(first)
    return first, second


def _check(config: SecurityConfig, kind: type) -> CloudProviderCheck:
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver.get_cloud_providers_to_check.return_value = set()
    check: CloudProviderCheck = kind(middleware)
    return check


def _fails_with(check: object, error: BaseException) -> None:
    def follow() -> None:
        raise error

    vars(check)["_follow_its_app_to_another_cloud_manager"] = follow


def _move(config: SecurityConfig) -> None:
    config.cloud_ip_store = OfflineCloudIpStore(["198.51.100.7/32"])


async def test_a_move_is_pushed_to_every_check_of_the_app_before_any_request() -> None:
    _, second = await _two_apps_on_the_default()
    before = cloud_handler_for(second)
    refresh = _check(second, CloudIpRefreshCheck)
    provider = _check(second, CloudProviderCheck)
    assert refresh.cloud_handler is before

    _move(second)

    assert refresh.cloud_handler is cloud_handler_for(second)
    assert provider.cloud_handler is cloud_handler_for(second)
    assert cloud_handler_for(second) is not before


async def test_a_move_of_another_app_tells_none_of_them() -> None:
    first, second = await _two_apps_on_the_default()
    check = _check(first, CloudProviderCheck)
    before = check.cloud_handler

    _move(second)

    assert check.cloud_handler is before


async def test_the_checks_hold_no_move_counter_to_poll_per_request() -> None:
    first, _ = await _two_apps_on_the_default()
    check = _check(first, CloudProviderCheck)
    refresh = _check(first, CloudIpRefreshCheck)

    assert not hasattr(check, "_moves")
    assert not hasattr(refresh, "_cloud_moves")


async def test_an_exception_in_one_follower_stops_none_of_the_others() -> None:
    _, second = await _two_apps_on_the_default()
    before = cloud_handler_for(second)
    broken = _check(second, CloudProviderCheck)
    healthy = _check(second, CloudIpRefreshCheck)
    _fails_with(broken, RuntimeError("boom"))

    with pytest.raises(RuntimeError, match="boom"):
        _move(second)

    assert healthy.cloud_handler is cloud_handler_for(second)
    assert cloud_handler_for(second) is not before


async def test_an_interrupt_is_raised_after_all_are_told_and_later_failures_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    _, second = await _two_apps_on_the_default()
    interrupted = _check(second, CloudProviderCheck)
    failing = _check(second, CloudProviderCheck)
    healthy = _check(second, CloudIpRefreshCheck)
    _fails_with(interrupted, KeyboardInterrupt())
    _fails_with(failing, ValueError("second failure"))

    with caplog.at_level(logging.ERROR, logger="guard_core.handlers.cloud"):
        with pytest.raises(KeyboardInterrupt):
            _move(second)

    assert healthy.cloud_handler is cloud_handler_for(second)
    assert [r.getMessage() for r in caplog.records if "follower" in r.getMessage()] == [
        "A cloud follower failed to follow its app: ValueError('second failure')"
    ]


async def test_a_failed_follower_never_leaves_the_store_unswitched() -> None:
    _, second = await _two_apps_on_the_default()
    broken = _check(second, CloudProviderCheck)
    _fails_with(broken, RuntimeError("boom"))
    store = OfflineCloudIpStore(["198.51.100.7/32"])

    with pytest.raises(RuntimeError):
        second.cloud_ip_store = store

    assert cloud_handler_for(second)._store is store


async def test_a_dropped_check_is_forgotten_and_never_told() -> None:
    _, second = await _two_apps_on_the_default()
    _check(second, CloudProviderCheck)
    gc.collect()
    kept = _check(second, CloudIpRefreshCheck)

    _move(second)

    assert kept.cloud_handler is cloud_handler_for(second)
    assert len(_cloud_followers._CLOUD_FOLLOWERS.for_app(second).refs) == 1


async def test_a_check_with_a_handler_assigned_on_it_keeps_it() -> None:
    _, second = await _two_apps_on_the_default()
    check = _check(second, CloudProviderCheck)
    mine = MagicMock()
    check.cloud_handler = mine

    _move(second)

    assert check.cloud_handler is mine


def test_the_move_counter_and_its_lookup_are_gone() -> None:
    assert not hasattr(cloud_module, "CloudMoves")
    assert not hasattr(cloud_module, "_CLOUD_MOVES")
    assert not hasattr(cloud_module, "cloud_moves_of")


@pytest.mark.parametrize("move_at", [1, 2], ids=["at-the-read", "at-the-confirmation"])
async def test_a_move_landing_between_the_ask_and_the_read_is_not_lost(
    monkeypatch: pytest.MonkeyPatch, move_at: int
) -> None:
    _, second = await _two_apps_on_the_default()
    before = cloud_handler_for(second)
    real = cloud_module.cloud_handler_for
    calls = [0]

    def read_a_manager_that_moves_first(config: SecurityConfig) -> object:
        calls[0] += 1
        if calls[0] == move_at:
            stale = real(config)
            _move(second)
            return stale
        return real(config)

    monkeypatch.setattr(
        cloud_module, "cloud_handler_for", read_a_manager_that_moves_first
    )

    check = _check(second, CloudProviderCheck)

    assert check.cloud_handler is real(second)
    assert check.cloud_handler is not before


class _RefsThatAnotherThreadRegistersIntoWhenPruned:
    """The follower list; the first time it is rewritten, another thread asks to be
    registered first (the interleaving a snapshot-then-rewrite loses)."""

    def __init__(self, items: list[weakref.ref[CloudFollower]]) -> None:
        self._items = items
        self.register: Callable[[], None] | None = None

    def append(self, item: weakref.ref[CloudFollower]) -> None:
        self._items.append(item)

    def __iter__(self) -> Iterator[weakref.ref[CloudFollower]]:
        return iter(self._items)

    def __setitem__(self, key: slice, value: list[weakref.ref[CloudFollower]]) -> None:
        register, self.register = self.register, None
        if register is not None:
            thread = threading.Thread(target=register, daemon=True)
            thread.start()
            thread.join(0.3)
        self._items[key] = value


async def test_a_check_registered_while_the_followers_are_told_stays_registered() -> (
    None
):
    _, second = await _two_apps_on_the_default()
    old = _check(second, CloudProviderCheck)
    followers = _cloud_followers._CLOUD_FOLLOWERS.for_app(second)
    late: list[CloudProviderCheck] = []

    def register_a_new_check() -> None:
        late.append(_check(second, CloudProviderCheck))

    refs = _RefsThatAnotherThreadRegistersIntoWhenPruned(list(followers.refs))
    refs.register = register_a_new_check
    vars(followers)["refs"] = refs

    _move(second)
    for _ in range(50):
        if late:
            break
        threading.Event().wait(0.02)

    assert old.cloud_handler is cloud_handler_for(second)
    assert [r for r in refs if r() is late[0]]
    assert late[0].cloud_handler is cloud_handler_for(second)
