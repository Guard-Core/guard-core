import asyncio
import gc
import logging
import time
import weakref
from collections.abc import Callable, Iterator
from dataclasses import dataclass

import pytest
from redis.asyncio import Redis

from guard_core._utils.app_managers import release_app
from guard_core._utils.app_scope import app_scope_of, in_app_scope
from guard_core._utils.rule_attribution_shared import _APP_RULE_MANAGERS
from guard_core.core.initialization import _handler_initializer_steps as steps_module
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers import ipban_handler as ipban_module
from guard_core.handlers import security_headers_handler as headers_module
from guard_core.handlers import suspatterns_handler as patterns_module
from guard_core.handlers._background_stop import background_task_is_live
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.handlers.dynamic_rule_handler import (
    DynamicRuleManager,
    dynamic_rule_manager_of_the_app,
)
from guard_core.handlers.ipban_handler import ip_ban_manager_for
from guard_core.handlers.ratelimit_handler import RateLimitManager
from guard_core.handlers.redis_handler import RedisManager
from guard_core.handlers.suspatterns_handler import sus_patterns_manager_for
from guard_core.models import SecurityConfig
from tests.bounded_threads import BARRIER_TIMEOUT_S, assert_task_finished
from tests.conftest import suite_redis_prefix
from tests.protocol_only_redis import REDIS_URL

_AWS_RANGES: tuple[set[str], dict[str, str]] = ({"198.51.100.0/24"}, {})
_BEFORE_SECOND_APP = ("held", "collected")
_SHUTDOWNS = ("closed_only", "closed_and_released")
_FETCH_TAKES_S = 0.3
# Every lazy start waits this long before it begins, so a pin that does not wait for
# the start reads what it has not written yet.
_LAZY_START_HELD_S = 0.3


@dataclass
class _App:
    config: SecurityConfig
    redis: RedisManager
    rate_limit: RateLimitManager
    initializer: HandlerInitializer


def _forget_every_default() -> None:
    ipban_module._APP_BAN_MANAGERS.forget_default()
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    patterns_module._APP_PATTERN_MANAGERS.forget_default()
    _APP_RULE_MANAGERS.forget_default()


@pytest.fixture(autouse=True)
def _every_default_unserved(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    _forget_every_default()
    monkeypatch.setattr(DynamicRuleManager, "_instance", None)
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False
    yield
    _forget_every_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    cloud_module.cloud_handler._redis_store_is_the_engines = False
    headers_module.security_headers_manager.redis_handler = None


@pytest.fixture(autouse=True)
def _providers_come_from_a_stub(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fetch(provider: str) -> tuple[set[str], dict[str, str]]:
        return _AWS_RANGES

    monkeypatch.setattr(cloud_module, "_fetch_provider_ranges", fetch)


@pytest.fixture(autouse=True)
def _every_lazy_start_is_held(monkeypatch: pytest.MonkeyPatch) -> None:
    original = steps_module.run_lazy_start

    async def held(start: steps_module.LazyStart) -> None:
        await asyncio.sleep(_LAZY_START_HELD_S)
        await original(start)

    monkeypatch.setattr(steps_module, "run_lazy_start", held)


@pytest.fixture
def slow_cloud_fetch(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every cloud fetch takes a while; the list holds the providers a fetch has
    started for, so a pin can stop an app while its lazy start is in the fetch."""
    started: list[str] = []

    async def fetch(provider: str) -> tuple[set[str], dict[str, str]]:
        started.append(provider)
        await asyncio.sleep(_FETCH_TAKES_S)
        return _AWS_RANGES

    monkeypatch.setattr(cloud_module, "_fetch_provider_ranges", fetch)
    return started


async def _start_app(prefix: str) -> _App:
    config = SecurityConfig(
        enable_redis=True,
        redis_url=REDIS_URL,
        redis_prefix=prefix,
        enable_agent=False,
        block_cloud_providers={"AWS"},
    )
    redis = RedisManager(config)
    rate_limit = RateLimitManager(config)
    initializer = HandlerInitializer(
        config, redis_handler=redis, rate_limit_handler=rate_limit
    )
    await initializer.initialize_redis_handlers()
    return _App(config, redis, rate_limit, initializer)


async def _settled(app: _App) -> _App:
    """The app's lazy start (the default) fetches cloud ranges in a background task;
    wait for it, so a test reads what the start wrote and not a race with it."""
    task = app.initializer._lazy_init_task
    assert task is not None
    await asyncio.wait_for(task, timeout=BARRIER_TIMEOUT_S)
    assert_task_finished(task)
    return app


async def _until(condition: Callable[[], bool]) -> None:
    deadline = time.monotonic() + BARRIER_TIMEOUT_S
    while not condition() and time.monotonic() < deadline:
        await asyncio.sleep(0.005)
    assert condition()


async def _shut_down(app: _App, shutdown: str) -> None:
    await app.redis.close()
    if shutdown == "closed_and_released":
        release_app(app.config)


async def _first_app_gone(
    prefix: str, before_second_app: str, shutdown: str
) -> tuple[_App | None, weakref.ref[SecurityConfig]]:
    """App A starts on the prefix and stops; its config stays referenced ("held") or
    is dropped and collected at this point ("collected"). Returns what keeps A alive,
    and a weak reference to its config."""
    first = await _start_app(prefix)
    await _shut_down(first, shutdown)
    config_ref = weakref.ref(first.config)
    if before_second_app == "held":
        return first, config_ref
    del first
    gc.collect()
    return None, config_ref


async def _read_cloud_key(prefix: str) -> bytes | None:
    client: Redis = Redis.from_url(REDIS_URL)
    try:
        value: bytes | None = await client.get(f"{prefix}cloud_ip_v2:AWS")
        return value
    finally:
        await client.aclose()


async def _delete_cloud_key(prefix: str) -> None:
    client: Redis = Redis.from_url(REDIS_URL)
    try:
        await client.delete(f"{prefix}cloud_ip_v2:AWS")
    finally:
        await client.aclose()


@pytest.mark.parametrize("shutdown", _SHUTDOWNS)
@pytest.mark.parametrize("before_second_app", _BEFORE_SECOND_APP)
async def test_second_app_refreshes_cloud_ranges_through_its_own_handler(
    before_second_app: str, shutdown: str, caplog: pytest.LogCaptureFixture
) -> None:
    prefix = suite_redis_prefix("wp-closed-cloud")
    survivor, config_ref = await _first_app_gone(prefix, before_second_app, shutdown)
    assert (config_ref() is None) == (before_second_app == "collected")
    await _delete_cloud_key(prefix)

    with caplog.at_level(logging.ERROR, logger="guard_core.handlers.cloud"):
        second = await _settled(await _start_app(prefix))

    assert "Failed to refresh" not in caplog.text
    assert await second.redis.get_key("cloud_ip_v2", "AWS") is not None
    del survivor
    await second.redis.close()


@pytest.mark.parametrize("shutdown", _SHUTDOWNS)
@pytest.mark.parametrize("before_second_app", _BEFORE_SECOND_APP)
async def test_second_app_headers_manager_holds_its_own_open_handler(
    before_second_app: str, shutdown: str
) -> None:
    prefix = suite_redis_prefix("wp-closed-headers")
    survivor, _ = await _first_app_gone(prefix, before_second_app, shutdown)

    second = await _start_app(prefix)

    assert headers_module.security_headers_manager.redis_handler is second.redis
    del survivor
    await second.redis.close()


@pytest.mark.parametrize("shutdown", _SHUTDOWNS)
@pytest.mark.parametrize("before_second_app", _BEFORE_SECOND_APP)
@pytest.mark.parametrize("kind", ["ipban", "cloud", "suspatterns", "rules"])
async def test_every_handler_kind_serves_second_app_its_own_open_handler(
    kind: str, before_second_app: str, shutdown: str
) -> None:
    prefix = suite_redis_prefix(f"wp-closed-{kind}")
    survivor, _ = await _first_app_gone(prefix, before_second_app, shutdown)
    second = await _start_app(prefix)
    rules = dynamic_rule_manager_of_the_app(second.config)
    await rules.initialize_redis(second.redis)

    with in_app_scope(app_scope_of(second.config)):
        served = {
            "ipban": ip_ban_manager_for(second.config).redis_handler,
            "cloud": cloud_handler_for(second.config).redis_handler,
            "suspatterns": sus_patterns_manager_for(second.config).redis_handler,
            "rules": rules.redis_handler,
        }[kind]

    assert served is second.redis
    assert not second.redis._closed
    del survivor
    await second.redis.close()


async def test_app_still_running_keeps_open_handlers_when_the_other_app_stops() -> None:
    prefix = suite_redis_prefix("wp-closed-running")
    first = await _settled(await _start_app(prefix))
    second = await _settled(await _start_app(prefix))
    await _delete_cloud_key(prefix)

    await _shut_down(first, "closed_and_released")

    assert headers_module.security_headers_manager.redis_handler is second.redis
    with in_app_scope(app_scope_of(second.config)):
        await cloud_handler_for(second.config).refresh_async({"AWS"})
    assert await second.redis.get_key("cloud_ip_v2", "AWS") is not None
    await second.redis.close()


async def test_headers_manager_skips_a_stopped_app_when_it_passes_the_handler_on() -> (
    None
):
    prefix = suite_redis_prefix("wp-closed-skip")
    first = await _start_app(prefix)
    stopped = await _start_app(prefix)
    running = await _start_app(prefix)
    await stopped.redis.close()

    await _shut_down(first, "closed_and_released")

    assert headers_module.security_headers_manager.redis_handler is running.redis
    await running.redis.close()


async def test_custom_store_of_a_stopped_app_is_not_served_to_the_next_app() -> None:
    prefix = suite_redis_prefix("wp-closed-custom-store")
    first = await _settled(await _start_app(prefix))
    custom = InMemoryCloudIpStore()
    cloud_handler_for(first.config).set_store(custom)
    await _shut_down(first, "closed_and_released")

    second = await _settled(await _start_app(prefix))

    assert cloud_module.cloud_handler._store is not custom
    assert await second.redis.get_key("cloud_ip_v2", "AWS") is not None
    await second.redis.close()


def test_a_manager_no_app_was_bound_to_keeps_its_store_when_asked_to_forget() -> None:
    manager = cloud_module.CloudManager._fresh()
    custom = InMemoryCloudIpStore()
    manager.set_store(custom)

    manager.forget_state_of_the_gone_app()

    assert manager._store is custom


@pytest.mark.parametrize("shutdown", _SHUTDOWNS)
async def test_a_stop_before_the_fetch_returns_writes_and_logs_nothing(
    shutdown: str, slow_cloud_fetch: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    prefix = suite_redis_prefix("wp-stop-before-fetch")
    app = await _start_app(prefix)
    task = app.initializer._lazy_init_task
    await _until(lambda: bool(slow_cloud_fetch))

    await _shut_down(app, shutdown)
    caplog.clear()
    await _until(lambda: not background_task_is_live(task))

    assert await _read_cloud_key(prefix) is None
    assert [r.name for r in caplog.records if r.name.startswith("guard_core")] == []


async def test_a_stopped_app_mid_fetch_frees_its_initializer_and_config(
    slow_cloud_fetch: list[str],
) -> None:
    app = await _start_app(suite_redis_prefix("wp-stop-frees"))
    task = weakref.ref(app.initializer._lazy_init_task)
    refs = (weakref.ref(app.initializer), weakref.ref(app.config))
    await _until(lambda: bool(slow_cloud_fetch))
    await _shut_down(app, "closed_only")

    del app
    gc.collect()

    assert [ref() for ref in refs] == [None, None]
    await _until(lambda: not background_task_is_live(task()))
