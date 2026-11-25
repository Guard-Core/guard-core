import logging
import time
from collections.abc import Callable

import pytest
from redis import Redis

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers import cloud_handler as cloud_module
from guard_core.sync.handlers._background_stop import background_task_is_live
from guard_core.sync.handlers.cloud_handler import CloudManager
from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.sync.handlers.redis_handler import RedisManager
from tests.bounded_threads import BARRIER_TIMEOUT_S
from tests.test_sync.conftest import suite_redis_prefix
from tests.test_sync.protocol_only_redis import REDIS_URL

_AWS_RANGES: tuple[set[str], dict[str, str]] = ({"198.51.100.0/24"}, {})
_FETCH_TAKES_S = 0.3


def _config(tag: str) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_redis=True,
        redis_url=REDIS_URL,
        redis_prefix=suite_redis_prefix(tag),
        enable_agent=False,
        block_cloud_providers={"AWS"},
    )


@pytest.fixture
def slow_cloud_fetch(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Every cloud fetch takes a while; the list holds the providers a fetch has
    started for, so a pin can close the app's Redis while the refresh is in it."""
    started: list[str] = []

    def fetch(provider: str) -> tuple[set[str], dict[str, str]]:
        started.append(provider)
        time.sleep(_FETCH_TAKES_S)
        return _AWS_RANGES

    monkeypatch.setattr(cloud_module, "_fetch_provider_ranges", fetch)
    return started


def _until(condition: Callable[[], bool], within: float) -> bool:
    deadline = time.monotonic() + within
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.005)
    return condition()


def _keys_under(prefix: str) -> list[bytes]:
    client: Redis = Redis.from_url(REDIS_URL)
    try:
        keys: list[bytes] = client.keys(f"{prefix}*")
        return keys
    finally:
        client.close()


@pytest.mark.parametrize("store_kind", ("redis_handler", "in_memory_store"))
def test_a_close_before_the_refresh_fetch_returns_writes_and_logs_nothing(
    store_kind: str, slow_cloud_fetch: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG)
    config = _config("wp-f7-refresh")
    redis = RedisManager(config)
    redis.initialize()
    store = InMemoryCloudIpStore()
    cloud = CloudManager._fresh()
    cloud.redis_handler = redis
    if store_kind == "in_memory_store":
        cloud.set_store(store)
    cloud.schedule_refresh({"AWS"})
    task = cloud._refresh_task
    assert _until(lambda: bool(slow_cloud_fetch), BARRIER_TIMEOUT_S)

    redis.close()
    caplog.clear()
    assert _until(lambda: not background_task_is_live(task), BARRIER_TIMEOUT_S)

    assert store.get("AWS") is None
    assert _keys_under(config.redis_prefix) == []
    assert [r.name for r in caplog.records if r.name.startswith("guard_core")] == []
