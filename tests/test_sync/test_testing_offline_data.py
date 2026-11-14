import time
from collections.abc import Generator
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from guard_core.exceptions import GeoDatabaseLoadError
from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.access_control import check_ip_country
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.handlers.cloud_handler import cloud_handler_for
from guard_core.sync.handlers.ipinfo_handler import IPInfoManager
from guard_core.sync.testing import (
    OfflineCloudIpStore,
    OfflineDataSettings,
    OfflineGeoIPHandler,
    offline_data_settings,
)

PROVIDERS = {"AWS", "Azure", "GCP"}
CLIENT = "203.0.113.9"
NETWORK_DOWN = MagicMock(side_effect=RuntimeError("network down"))


@pytest.fixture(autouse=True)
def _reset_geo_singleton() -> Generator[None, None, None]:
    IPInfoManager._instance = None
    yield
    IPInfoManager._instance = None


def _start(config: SyncSecurityConfig) -> None:
    initializer = HandlerInitializer(
        config=config, redis_handler=None, geo_ip_handler=config.geo_ip_handler
    )
    with patch(
        "guard_core.sync.handlers.cloud_handler._fetch_provider_ranges", NETWORK_DOWN
    ):
        initializer.initialize_redis_handlers()


def _unknown_after_the_grace(config: SyncSecurityConfig) -> list[str]:
    cloud = cloud_handler_for(config)
    cloud.providers_without_ranges(PROVIDERS, config)
    now = time.monotonic()
    with patch("time.monotonic", lambda: now + 3600):
        return cloud.providers_without_ranges(PROVIDERS, config)


def _offline_config(settings: OfflineDataSettings) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_redis=False,
        lazy_init=False,
        blocked_countries=["CN"],
        block_cloud_providers=PROVIDERS,
        **settings,
    )


def test_an_app_with_the_offline_settings_knows_its_ranges_and_countries() -> None:
    settings = offline_data_settings("US")
    config = _offline_config(settings)
    _start(config)

    assert _unknown_after_the_grace(config) == []
    assert check_ip_country(CLIENT, config, settings["geo_ip_handler"]) is False


def test_the_same_app_without_them_has_both_symptoms_offline(
    tmp_path: Path,
) -> None:
    manager = IPInfoManager(token="tok", db_path=tmp_path / "geo.mmdb")
    config = SyncSecurityConfig(
        enable_redis=False,
        lazy_init=False,
        ipinfo_token="tok",
        ipinfo_db_path=manager.db_path,
        blocked_countries=["CN"],
        block_cloud_providers=PROVIDERS,
    )
    with patch.object(manager, "_download_database", NETWORK_DOWN):
        _start(config)

        assert _unknown_after_the_grace(config) == sorted(PROVIDERS)
        with pytest.raises(GeoDatabaseLoadError):
            check_ip_country(CLIENT, config, manager)


def test_the_offline_store_can_place_a_client_inside_every_provider() -> None:
    config = SyncSecurityConfig(
        enable_redis=False,
        lazy_init=False,
        block_cloud_providers=PROVIDERS,
        cloud_ip_store=OfflineCloudIpStore([f"{CLIENT}/32"]),
    )
    _start(config)

    assert cloud_handler_for(config).is_cloud_ip(CLIENT, PROVIDERS) is True
    assert cloud_handler_for(config).is_cloud_ip("198.51.100.1", PROVIDERS) is False


def test_the_default_snapshot_holds_no_real_client() -> None:
    config = _offline_config(offline_data_settings())
    _start(config)

    assert cloud_handler_for(config).is_cloud_ip(CLIENT, PROVIDERS) is False


def test_the_offline_store_ignores_writes_and_clears() -> None:
    store = OfflineCloudIpStore()
    before = store.get("AWS")

    store.set("AWS", {"198.51.100.0/24"}, ttl=5)
    store.clear()

    assert store.get("AWS") == before
    assert store.get("Azure") == before


def test_the_offline_geo_handler_answers_from_memory() -> None:
    handler = OfflineGeoIPHandler("DE")

    assert handler.is_initialized is True
    assert handler.get_country(CLIENT) == "DE"
    assert OfflineGeoIPHandler().get_country(CLIENT) is None
    handler.initialize()
    handler.initialize_redis(MagicMock())
    handler.initialize_agent(MagicMock())
    handler.refresh()
    handler.close()


def test_an_empty_offline_store_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one network"):
        OfflineCloudIpStore([])


def test_an_offline_store_entry_with_host_bits_is_refused_by_name() -> None:
    with pytest.raises(ValueError, match="10.0.0.5/24.*host bits set"):
        OfflineCloudIpStore(["198.51.100.0/24", "10.0.0.5/24"])
