"""The registry of live configs that the log helpers' fallback reads: a log call
never raises or hangs while another thread builds a config or the collector runs,
and every way a config is made is registered."""

import copy
import gc
import pickle
import threading
import time
from collections.abc import Callable

import pytest

from guard_core import _parked_records
from guard_core.models import SecurityConfig, SyncSecurityConfig
from guard_core.sync._utils import log_privacy as privacy
from guard_core.sync.testing import offline_data_settings

_BASE = {
    "enable_redis": False,
    "fail_on_misconfiguration": False,
    **offline_data_settings(),
}
_BOUND_SECONDS = 5.0


def _config(**fields: object) -> SyncSecurityConfig:
    return SecurityConfig.model_validate({**_BASE, **fields})


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_log_call_never_raises_while_other_threads_build_configs_and_collect() -> (
    None
):
    keep = [_config(log_client_ip="truncate") for _ in range(300)]
    stop = time.monotonic() + 2.0
    errors: list[str] = []

    def maker() -> None:
        try:
            while time.monotonic() < stop:
                made = _config(log_client_ip="truncate")
                made.log_client_ip = "truncate"
        except BaseException as error:
            errors.append(f"maker {error!r}")

    def reader() -> None:
        try:
            while time.monotonic() < stop:
                privacy.log_ip("203.0.113.77")
                privacy.log_request_url("/a?b=1")
                privacy.log_header_value("v")
        except BaseException as error:
            errors.append(f"reader {error!r}")

    def collector() -> None:
        while time.monotonic() < stop:
            gc.collect()

    threads = [
        threading.Thread(target=target)
        for target in (maker, maker, reader, reader, collector)
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(_BOUND_SECONDS)
    assert [t.name for t in threads if t.is_alive()] == [], "a thread hung"
    assert errors == []
    assert len(keep) == 300


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_a_collector_pass_inside_a_locked_section_neither_hangs_nor_raises() -> None:
    config = _config(log_client_ip="truncate")
    outcome: list[str] = []

    for _ in range(3):
        garbage = _config(log_client_ip="truncate")
        garbage.__dict__["me"] = garbage

    def run() -> None:
        with _parked_records._registry_lock:
            gc.collect()
            outcome.append(privacy.log_ip("203.0.113.77"))

    worker = threading.Thread(target=run)
    worker.start()
    worker.join(_BOUND_SECONDS)

    assert not worker.is_alive(), "a collector pass inside the locked section hung"
    assert outcome == ["203.0.113.0/24"]
    assert config.log_client_ip == "truncate"


def _each_path(
    source: SyncSecurityConfig,
) -> dict[str, Callable[[], SyncSecurityConfig]]:
    fields = {**_BASE, "log_client_ip": "truncate"}
    return {
        "the constructor": lambda: SyncSecurityConfig(
            enable_redis=False,
            fail_on_misconfiguration=False,
            log_client_ip="truncate",
            **offline_data_settings(),
        ),
        "model_copy()": lambda: source.model_copy(),
        "model_copy(update=)": lambda: source.model_copy(update={"rate_limit": 7}),
        "model_copy(deep=True)": lambda: source.model_copy(deep=True),
        "copy.copy": lambda: copy.copy(source),
        "copy.deepcopy": lambda: copy.deepcopy(source),
        "a pickle round trip": lambda: pickle.loads(pickle.dumps(source)),
        "model_validate": lambda: SecurityConfig.model_validate(fields),
        "model_validate_json": lambda: SecurityConfig.model_validate_json(
            source.model_dump_json(exclude={"geo_ip_handler", "cloud_ip_store"})
        ),
        "model_construct": lambda: SyncSecurityConfig.model_construct(
            log_client_ip="truncate"
        ),
    }


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
@pytest.mark.parametrize(
    "path",
    [
        "the constructor",
        "model_copy()",
        "model_copy(update=)",
        "model_copy(deep=True)",
        "copy.copy",
        "copy.deepcopy",
        "a pickle round trip",
        "model_validate",
        "model_validate_json",
        "model_construct",
    ],
)
def test_every_way_of_making_a_config_registers_it(path: str) -> None:
    source = _config(log_client_ip="truncate")
    made = _each_path(source)[path]()

    assert any(c is made for c in _parked_records.live_configs())
    assert any(reference() is made for reference in _parked_records._LIVE_CONFIGS), (
        "not in the live registry"
    )


@pytest.mark.usefixtures("lenient_unscoped_log_helpers")
def test_an_app_that_binds_registers_its_config_at_the_engine_entry() -> None:
    from guard_core.sync._utils.app_scope import app_scope_of

    config = _config(log_client_ip="truncate")
    _parked_records._LIVE_CONFIGS = ()
    _parked_records._PRIVATE_MODE_CONFIGS = ()

    app_scope_of(config)

    assert any(c is config for c in _parked_records.live_configs())
