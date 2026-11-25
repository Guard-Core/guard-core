import asyncio
import contextlib
import gc
import threading
import time
import warnings
import weakref
from collections.abc import Callable, Iterator
from unittest.mock import Mock

import pytest
from redis.asyncio import Redis
from redis.asyncio.connection import Connection

from guard_core import _redis_abandoned_client as abandoned
from guard_core._redis_abandoned_client import abandon_client
from guard_core._redis_client_loop import EventLoop
from guard_core.handlers.redis_handler import RedisManager
from guard_core.models import SecurityConfig
from tests.bounded_threads import BARRIER_TIMEOUT_S, assert_task_finished
from tests.conftest import REDIS_URL, suite_redis_prefix


@pytest.fixture(autouse=True)
def _empty_registry() -> Iterator[None]:
    abandoned._pending.clear()
    yield
    abandoned._pending.clear()


def _manager() -> RedisManager:
    return RedisManager(
        SecurityConfig(
            enable_redis=True,
            redis_url=REDIS_URL,
            redis_prefix=suite_redis_prefix("wp336abandon"),
        )
    )


async def _use(manager: RedisManager) -> None:
    await manager.initialize()
    await manager.get_key("probe", "k")


def _resource_warnings_while(action: Callable[[], None]) -> list[str]:
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        action()
        gc.collect()
    return [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)]


def _connections_of(client: Redis) -> list[Connection]:
    pool = client.connection_pool
    return [*pool._available_connections, *pool._in_use_connections]


def test_a_client_left_by_a_finished_loop_leaks_nothing_in_the_next_loop() -> None:
    manager = _manager()
    asyncio.run(_use(manager))

    def second_loop() -> None:
        asyncio.run(_use(manager))
        asyncio.run(manager.close())

    assert _resource_warnings_while(second_loop) == []


def test_a_closed_loops_client_has_every_socket_released() -> None:
    manager = _manager()
    asyncio.run(_use(manager))
    client = manager._redis
    assert client is not None
    loop = manager._client_loop
    assert loop is not None and loop.is_closed()
    assert _connections_of(client)

    abandon_client(client, loop)

    assert all(c._writer is None for c in _connections_of(client))


def test_a_loop_closing_after_the_running_check_still_gets_its_sockets_dropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = _manager()
    asyncio.run(_use(manager))
    client = manager._redis
    loop = manager._client_loop
    assert client is not None and loop is not None and loop.is_closed()
    monkeypatch.setattr(loop, "is_running", lambda: True)

    abandon_client(client, loop)

    assert all(c._writer is None for c in _connections_of(client))


def test_a_running_loops_client_is_dropped_on_its_own_thread_not_this_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = _manager()
    loop_ready = threading.Event()
    stop = asyncio.Event()
    owner: dict[str, EventLoop] = {}

    async def own_the_client() -> None:
        await _use(manager)
        owner["loop"] = asyncio.get_running_loop()
        loop_ready.set()
        await stop.wait()

    thread = threading.Thread(target=lambda: asyncio.run(own_the_client()))
    thread.start()
    assert loop_ready.wait(10)
    client = manager._redis
    assert client is not None
    dropped_on = threading.Event()
    seen: list[int] = []
    original = abandoned._close_connection

    def record_thread(connection: Connection) -> None:
        seen.append(threading.get_ident())
        original(connection)
        dropped_on.set()

    monkeypatch.setattr(abandoned, "_close_connection", record_thread)
    abandon_client(client, owner["loop"])
    assert dropped_on.wait(10)
    owner["loop"].call_soon_threadsafe(stop.set)
    thread.join(10)
    assert not thread.is_alive(), thread.name
    assert_task_finished(thread, 10)

    assert seen == [thread.ident]


def test_a_connection_that_never_connected_is_left_alone() -> None:
    manager = _manager()
    asyncio.run(_use(manager))
    client = manager._redis
    assert client is not None
    loop = manager._client_loop
    assert loop is not None
    client.connection_pool._available_connections.append(Connection())

    abandon_client(client, loop)

    assert all(c._writer is None for c in _connections_of(client))


class _CountsItsOwnClose(Connection):
    closed_by_redis_py = 0

    def _close(self) -> None:
        self.closed_by_redis_py += 1


class _WithoutItsOwnClose(Connection):
    """A connection of a redis-py before 5.0.2: it has no ``_close``."""

    def __getattribute__(self, name: str) -> object:
        if name == "_close":
            raise AttributeError(name)
        return super().__getattribute__(name)


def test_redis_pys_own_close_is_the_one_called_where_the_connection_has_it() -> None:
    connection = _CountsItsOwnClose()
    writer = Mock(spec=asyncio.StreamWriter)
    connection._writer = writer

    abandoned._close_connection(connection)

    assert connection.closed_by_redis_py == 1
    writer.close.assert_not_called()
    assert connection._writer is writer
    connection._writer = None


def test_a_connection_lacking_its_own_close_has_its_writer_closed_and_forgotten() -> (
    None
):
    connection = _WithoutItsOwnClose()
    writer = Mock(spec=asyncio.StreamWriter)
    connection._writer = writer
    connection._reader = Mock(spec=asyncio.StreamReader)

    abandoned._close_connection(connection)

    writer.close.assert_called_once_with()
    assert connection._writer is None
    assert connection._reader is None


def test_a_connection_without_its_own_close_or_a_writer_is_left_forgotten() -> None:
    connection = _WithoutItsOwnClose()
    connection._reader = Mock(spec=asyncio.StreamReader)

    abandoned._close_connection(connection)

    assert connection._writer is None
    assert connection._reader is None


def _record_drops(monkeypatch: pytest.MonkeyPatch) -> list[Redis]:
    dropped: list[Redis] = []
    real_drop = abandoned._drop_connection_sockets

    def drop(client: Redis) -> None:
        dropped.append(client)
        real_drop(client)

    monkeypatch.setattr(abandoned, "_drop_connection_sockets", drop)
    return dropped


def _new_client() -> Redis:
    return Redis.from_url(REDIS_URL)


def _loop_in_its_last_iteration(
    loop: EventLoop,
) -> tuple[threading.Thread, threading.Event]:
    in_last, release = threading.Event(), threading.Event()

    def last() -> None:
        loop.stop()
        in_last.set()
        release.wait(5)

    def run() -> None:
        loop.call_soon(last)
        loop.run_forever()
        loop.close()

    thread = threading.Thread(target=run)
    thread.start()
    assert in_last.wait(5)
    return thread, release


def test_a_client_abandoned_to_a_loop_in_its_last_iteration_is_dropped_at_the_sweep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    loop = asyncio.new_event_loop()
    thread, release = _loop_in_its_last_iteration(loop)
    client = _new_client()
    assert loop.is_running()

    abandon_client(client, loop)
    release.set()
    thread.join(5)
    assert not thread.is_alive(), thread.name
    assert_task_finished(thread, 5)
    assert loop.is_closed() and dropped == []

    abandoned.sweep_abandoned_clients()

    assert dropped == [client]


def test_the_next_abandon_sweeps_a_client_stranded_on_a_closed_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    loop = asyncio.new_event_loop()
    thread, release = _loop_in_its_last_iteration(loop)
    stranded, other = _new_client(), _new_client()
    abandon_client(stranded, loop)
    release.set()
    thread.join(5)
    assert not thread.is_alive(), thread.name
    assert_task_finished(thread, 5)
    closed = asyncio.new_event_loop()
    closed.close()

    abandon_client(other, closed)

    assert dropped == [stranded, other]


def test_a_running_loop_drops_on_its_own_thread_and_leaves_nothing_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    loop = asyncio.new_event_loop()
    thread = threading.Thread(target=loop.run_forever)
    thread.start()
    client = _new_client()
    try:
        abandon_client(client, loop)
        asyncio.run_coroutine_threadsafe(asyncio.sleep(0), loop).result(5)
    finally:
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        assert not thread.is_alive(), thread.name
        assert_task_finished(thread, 5)
        loop.close()

    assert dropped == [client] and abandoned._pending == {}


def test_many_loops_stopping_while_clients_are_abandoned_leave_none_undropped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    clients: list[Redis] = []

    def churn() -> None:
        loop = asyncio.new_event_loop()
        thread = threading.Thread(target=loop.run_forever)
        thread.start()
        client = _new_client()
        clients.append(client)
        abandon_client(client, loop)
        loop.call_soon_threadsafe(loop.stop)
        thread.join(5)
        assert not thread.is_alive(), thread.name
        assert_task_finished(thread, 5)
        loop.close()

    workers = [threading.Thread(target=churn) for _ in range(200)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(10)
        assert not worker.is_alive(), worker.name
        assert_task_finished(worker, 10)
    abandoned.sweep_abandoned_clients()

    assert sorted(map(id, dropped)) == sorted(map(id, clients))
    assert abandoned._pending == {}


class _SlowToAnswerIsClosed(asyncio.SelectorEventLoop):
    """Widens the window between a sweep listing its entries and claiming them."""

    def is_closed(self) -> bool:
        time.sleep(0.0005)
        return super().is_closed()


class _LoopThatClosesQuietlyWhenCollected(asyncio.SelectorEventLoop):
    def __del__(self) -> None:
        with contextlib.suppress(ValueError):
            self.close()


def _strand(client: Redis, slow: bool = False) -> EventLoop:
    loop = _SlowToAnswerIsClosed() if slow else asyncio.new_event_loop()
    thread, release = _loop_in_its_last_iteration(loop)
    abandon_client(client, loop)
    release.set()
    thread.join(5)
    assert not thread.is_alive(), thread.name
    assert_task_finished(thread, 5)
    assert loop.is_closed()
    return loop


def _pending_token_of(client: Redis) -> int:
    return next(t for t, (c, _) in abandoned._pending.items() if c is client)


def test_a_drop_that_raises_stops_neither_the_others_nor_the_callers_own(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    dropped: list[Redis] = []
    bad, good, own = _new_client(), _new_client(), _new_client()

    def drop(client: Redis) -> None:
        if client is bad:
            raise RuntimeError("boom")
        dropped.append(client)

    monkeypatch.setattr(abandoned, "_drop_connection_sockets", drop)
    _strand(bad)
    _strand(good)
    closed = asyncio.new_event_loop()
    closed.close()

    abandon_client(own, closed)

    assert dropped == [good, own] and abandoned._pending == {}
    assert "An abandoned Redis client could not be dropped" in caplog.text
    assert "boom" not in caplog.text


def test_a_callback_and_a_sweep_never_both_drop_the_same_client(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    first, second = _new_client(), _new_client()
    _strand(first)
    token = _pending_token_of(first)
    abandoned._drop_pending(token)
    abandoned.sweep_abandoned_clients()
    _strand(second)
    token = _pending_token_of(second)
    abandoned.sweep_abandoned_clients()
    abandoned._drop_pending(token)

    assert dropped == [first, second]


def test_callbacks_racing_sweeps_drop_each_client_exactly_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped: list[Redis] = []

    def slow_drop(client: Redis) -> None:
        time.sleep(0.001)  # widens the window between claiming and dropping
        dropped.append(client)

    monkeypatch.setattr(abandoned, "_drop_connection_sockets", slow_drop)
    clients = [_new_client() for _ in range(40)]
    # every loop is closed and kept alive: sweeps and callbacks contend
    loops = [_strand(client, slow=True) for client in clients]
    tokens = list(abandoned._pending)
    barrier = threading.Barrier(4, timeout=BARRIER_TIMEOUT_S)
    failures: list[BaseException] = []

    def contend(action: Callable[[], None]) -> None:
        try:
            barrier.wait(BARRIER_TIMEOUT_S)
            action()
        except BaseException as error:
            failures.append(error)
            barrier.abort()

    def callbacks() -> None:
        for token in tokens:
            abandoned._drop_pending(token)

    def sweeps() -> None:
        for _ in tokens:
            abandoned.sweep_abandoned_clients()

    workers = [
        threading.Thread(target=contend, args=(f,))
        for f in (callbacks, callbacks, sweeps, sweeps)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join(30)
        assert not worker.is_alive(), worker.name

    assert failures == [] and len(loops) == len(clients)
    assert sorted(map(id, dropped)) == sorted(map(id, clients))
    assert abandoned._pending == {}


def test_loops_collected_before_any_sweep_leave_nothing_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    clients = [_new_client() for _ in range(25)]

    def stop_and_abandon_to_a_loop_nobody_keeps(client: Redis) -> None:
        loop = _LoopThatClosesQuietlyWhenCollected()
        loop.call_soon(loop.stop)
        loop.run_forever()
        abandon_client(client, loop)

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", ResourceWarning)
        for client in clients:
            stop_and_abandon_to_a_loop_nobody_keeps(client)
        gc.collect()

    abandoned.sweep_abandoned_clients()

    assert abandoned._pending == {}
    assert sorted(map(id, dropped)) == sorted(map(id, clients))


def test_a_stopped_loop_that_runs_again_drops_on_its_own_thread_never_from_a_sweep(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[int] = []
    monkeypatch.setattr(
        abandoned,
        "_drop_connection_sockets",
        lambda _client: seen.append(threading.get_ident()),
    )
    loop = asyncio.new_event_loop()
    stopped, run_again = threading.Event(), threading.Event()

    def run() -> None:
        loop.call_soon(loop.stop)
        loop.run_forever()
        stopped.set()
        run_again.wait(5)
        loop.run_until_complete(asyncio.sleep(0))
        loop.close()

    thread = threading.Thread(target=run)
    thread.start()
    assert stopped.wait(5)
    abandon_client(_new_client(), loop)
    abandoned.sweep_abandoned_clients()
    assert seen == [] and len(abandoned._pending) == 1

    run_again.set()
    thread.join(5)
    assert not thread.is_alive(), thread.name
    assert_task_finished(thread, 5)

    assert seen == [thread.ident] and abandoned._pending == {}


def test_a_stopped_loop_that_is_closed_without_running_again_is_swept_later(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    loop = asyncio.new_event_loop()
    loop.call_soon(loop.stop)
    loop.run_forever()
    client = _new_client()
    abandon_client(client, loop)
    loop.close()
    assert dropped == []

    abandoned.sweep_abandoned_clients()

    assert dropped == [client]


def test_the_exit_hook_drops_whatever_is_still_pending(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    loop = asyncio.new_event_loop()
    client = _new_client()
    abandon_client(client, loop)
    abandoned.sweep_abandoned_clients()
    assert dropped == []

    abandoned._drop_everything_pending_at_exit()
    loop.close()

    assert dropped == [client]


def test_the_next_connect_drops_a_stranded_client_without_another_abandon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)
    stranded = _new_client()
    _strand(stranded)

    manager = _manager()
    asyncio.run(_use(manager))
    dropped_by_connect = stranded in dropped
    asyncio.run(manager.close())

    assert dropped_by_connect


def test_close_drops_a_stranded_client_without_another_abandon(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = _manager()
    asyncio.run(_use(manager))
    dropped = _record_drops(monkeypatch)
    stranded = _new_client()
    _strand(stranded)

    asyncio.run(manager.close())

    assert stranded in dropped


def test_a_connected_client_keeps_its_stopped_loop_alive_until_the_loop_is_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dropped = _record_drops(monkeypatch)

    async def connect() -> Redis:
        client = _new_client()
        await client.ping()
        return client

    loop = asyncio.new_event_loop()
    client = loop.run_until_complete(connect())
    connection = _connections_of(client)[0]
    assert connection._writer is not None
    transport = connection._writer.transport
    abandon_client(client, loop)
    loop_ref = weakref.ref(loop)
    del loop, client, connection
    gc.collect()
    abandoned.sweep_abandoned_clients()

    resolved = loop_ref()
    assert resolved is not None and len(abandoned._pending) == 1 and dropped == []
    resolved.close()
    del resolved
    abandoned.sweep_abandoned_clients()

    assert abandoned._pending == {} and len(dropped) == 1
    assert transport.is_closing()


def test_exit_warns_once_with_the_count_of_clients_whose_loop_is_still_open(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _record_drops(monkeypatch)
    open_loops = [asyncio.new_event_loop() for _ in range(2)]
    closed_loop = asyncio.new_event_loop()
    closed_loop.close()
    for loop in open_loops:
        abandon_client(_new_client(), loop)
    abandoned._pending[next(abandoned._pending_ids)] = (
        _new_client(),
        weakref.ref(closed_loop),
    )

    with caplog.at_level("WARNING", logger=abandoned.__name__):
        abandoned._drop_everything_pending_at_exit()
    for loop in open_loops:
        loop.close()

    assert [r.getMessage() for r in caplog.records] == [
        "Abandoned Redis clients were dropped at exit while their event loop "
        "was neither closed nor collected: 2"
    ]


def test_exit_logs_nothing_when_every_pending_loop_is_closed(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _record_drops(monkeypatch)
    _strand(_new_client())

    with caplog.at_level("WARNING", logger=abandoned.__name__):
        abandoned._drop_everything_pending_at_exit()

    assert caplog.records == []
