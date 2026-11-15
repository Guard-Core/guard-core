"""The sync tree shares one client across threads; the loop-parking of the async tree
still runs here when a client is recorded under a loop that is alive."""

import asyncio
from collections.abc import Iterator
from unittest.mock import MagicMock

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers.redis_handler import RedisManager
from tests.conftest import REDIS_URL


@pytest.fixture
def manager() -> Iterator[RedisManager]:
    yield RedisManager(
        SyncSecurityConfig(
            enable_redis=True, redis_url=REDIS_URL, redis_prefix="wp781syncparked:"
        )
    )


@pytest.fixture
def live_loop() -> Iterator[asyncio.AbstractEventLoop]:
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def test_a_client_of_a_live_loop_is_parked_not_closed_and_close_releases_it(
    manager: RedisManager, live_loop: asyncio.AbstractEventLoop
) -> None:
    manager.initialize()
    first = manager._redis
    assert first is not None
    manager._client_loop = live_loop
    second = MagicMock()

    assert manager._swap_client(second, None, None) == (None, None, None)

    assert manager._redis is second
    assert manager._parked_clients()[live_loop][0] is first
    assert manager.is_connected_on_this_loop() is True
    assert manager.is_connected() is True
    manager._client_loop = live_loop
    assert manager.is_connected_on_this_loop() is False
    manager.close()
    assert manager._parked_clients() == {}
    assert manager.is_connected() is False


def test_a_parked_client_recorded_for_this_thread_is_adopted_by_a_connect(
    manager: RedisManager,
) -> None:
    manager.initialize()
    parked = manager._redis
    assert parked is not None
    key = manager._pool_key
    manager._redis = None
    manager._parked_clients()[None] = (parked, key)

    manager.initialize()

    assert manager._redis is parked
    assert manager._parked_clients() == {}
    manager.close()


def test_a_connect_keeps_the_main_client_of_another_live_loop_and_its_parked_ones(
    manager: RedisManager, live_loop: asyncio.AbstractEventLoop
) -> None:
    manager.initialize()
    main = manager._redis
    assert main is not None
    manager._client_loop = live_loop
    parked_on_live_loop = MagicMock()
    manager._parked_clients()[live_loop] = (parked_on_live_loop, None)

    manager._discard_before_connecting()

    assert manager._redis is main
    assert manager._parked_clients() == {live_loop: (parked_on_live_loop, None)}
    manager._client_loop = None
    manager._parked_clients().clear()
    manager.close()


def test_a_connect_drops_the_parked_client_of_a_closed_loop_only(
    manager: RedisManager, live_loop: asyncio.AbstractEventLoop
) -> None:
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    parked_on_closed_loop = MagicMock()
    parked_on_live_loop = MagicMock()
    manager._parked_clients()[closed_loop] = (parked_on_closed_loop, None)
    manager._parked_clients()[live_loop] = (parked_on_live_loop, None)

    manager._discard_before_connecting()

    assert manager._parked_clients() == {live_loop: (parked_on_live_loop, None)}
    parked_on_live_loop.close.assert_not_called()


def test_a_checkout_on_a_thread_with_a_parked_client_uses_it_without_connecting(
    manager: RedisManager,
    live_loop: asyncio.AbstractEventLoop,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    connects: list[str] = []
    monkeypatch.setattr(manager, "initialize", lambda: connects.append("connect"))
    other_loops_main = MagicMock()
    parked_here = MagicMock()
    manager._redis = other_loops_main
    manager._client_loop = live_loop
    manager._parked_clients()[None] = (parked_here, None)

    with manager.get_connection() as client:
        assert client is parked_here

    assert connects == []

    manager._redis = None
    manager._client_loop = None
    manager._parked_clients().clear()


def test_a_connect_discards_a_main_client_that_has_no_loop(
    manager: RedisManager,
) -> None:
    async def connect_on_a_running_loop() -> None:
        manager._redis = MagicMock()
        manager._client_loop = None
        manager._discard_before_connecting()

    asyncio.run(connect_on_a_running_loop())

    assert manager._redis is None


def test_a_connect_discards_the_main_client_of_the_loop_it_runs_on(
    manager: RedisManager,
) -> None:
    async def connect_on_the_loop_of_the_main_client() -> None:
        manager._redis = MagicMock()
        manager._client_loop = asyncio.get_running_loop()
        manager._discard_before_connecting()

    asyncio.run(connect_on_the_loop_of_the_main_client())

    assert manager._redis is None


def test_a_connect_discards_the_main_client_of_a_closed_loop(
    manager: RedisManager,
) -> None:
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    manager._redis = MagicMock()
    manager._client_loop = closed_loop

    manager._discard_before_connecting()

    assert manager._redis is None
