import logging
import threading

import pytest

from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers._background_stop import (
    LAZY_START_STOP,
    LazyStartStopped,
    lazy_start_checkpoint,
)
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore


def test_a_checkpoint_ends_a_start_only_once_its_stop_is_set() -> None:
    stop = threading.Event()
    token = LAZY_START_STOP.set(stop)
    try:
        lazy_start_checkpoint()
        stop.set()
        with pytest.raises(LazyStartStopped):
            lazy_start_checkpoint()
    finally:
        LAZY_START_STOP.reset(token)
    lazy_start_checkpoint()


async def test_a_range_fetched_after_the_stop_stays_out_of_the_store(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    stop = threading.Event()

    async def fetch(provider: str) -> tuple[set[str], dict[str, str]]:
        stop.set()
        return {"198.51.100.0/24"}, {}

    monkeypatch.setattr(cloud_module, "_fetch_provider_ranges", fetch)
    store = InMemoryCloudIpStore()
    manager = cloud_module.CloudManager._fresh()
    manager.set_store(store)
    caplog.set_level(logging.DEBUG)

    token = LAZY_START_STOP.set(stop)
    try:
        with pytest.raises(LazyStartStopped):
            await manager.refresh_async({"AWS"})
    finally:
        LAZY_START_STOP.reset(token)

    assert await store.get("AWS") is None
    assert not manager.ip_ranges.get("AWS")
    assert [r.name for r in caplog.records if r.name.startswith("guard_core")] == []
