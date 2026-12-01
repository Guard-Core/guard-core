"""The registry of live configs that the log helpers' fallback reads: a log call
never raises or hangs while another thread builds a config or the collector runs,
and every way a config is made is registered."""

import copy
import gc
import pickle
import sys
import threading
import time
import weakref
from collections.abc import Callable
from types import FrameType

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
    _parked_records._LIVE_CONFIGS = _parked_records._WeakIdentityIndex()
    _parked_records._PRIVATE_MODE_CONFIGS = _parked_records._WeakIdentityIndex()

    app_scope_of(config)

    assert any(c is config for c in _parked_records.live_configs())


_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]


class _Tracked:
    """Anything with a weak reference stands for a config in the registry."""


def _opcodes_of(work: Callable[[], None], budget: int | None = None) -> int:
    """Opcodes ``work`` runs; past ``budget`` the count raises, so a cost that grows
    with the registry fails at once instead of running for minutes."""
    count = [0]

    def trace(frame: FrameType, event: str, arg: object) -> "_Tracer | None":
        frame.f_trace_opcodes = True
        if event == "opcode":
            count[0] += 1
            if budget is not None and count[0] > budget:
                raise AssertionError(f"over the budget of {budget} opcodes")
        return trace

    previous = sys.gettrace()
    gc.collect()
    gc.disable()
    sys.settrace(trace)
    try:
        work()
    finally:
        sys.settrace(previous)
        gc.enable()
    return count[0]


def _fill(live: list[_Tracked], size: int) -> None:
    """Settle a registry of ``size`` live entries as inserting them would leave it."""
    index = _parked_records._LIVE_CONFIGS
    while len(live) < size:
        made = _Tracked()
        index.entries[id(made)] = weakref.ref(made)
        live.append(made)
    index.prune_at = max(_parked_records._PRUNE_FLOOR, 2 * len(index.entries))


def _insert_many(count: int) -> Callable[[], None]:
    def work() -> None:
        held = [_Tracked() for _ in range(count)]
        for item in held:
            _parked_records.track_live_config(item)

    return work


@pytest.mark.parametrize("size", [1, 2000, 12000, 32000])
def test_registering_a_known_config_costs_the_same_at_any_registry_size(
    size: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    live: list[_Tracked] = []
    others = len(_parked_records._LIVE_CONFIGS.entries)
    _fill(live, size)
    known = live[-1]

    def refuse_the_lock(*_: object) -> None:
        raise AssertionError("a known config took the registry lock")

    class _NoLock:
        __enter__ = refuse_the_lock
        __exit__ = refuse_the_lock

    monkeypatch.setattr(_parked_records, "_registry_lock", _NoLock())
    entries = _parked_records._LIVE_CONFIGS.entries
    again = _opcodes_of(lambda: _parked_records.track_live_config(known), budget=200)

    assert _parked_records._LIVE_CONFIGS.entries is entries
    assert len(entries) == size + others
    assert again < 60, again


def test_registering_a_known_private_config_again_takes_no_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    made = _config(log_client_ip="truncate")
    _parked_records.track_live_config(made)
    before = _parked_records._PRIVATE_MODE_CONFIGS.entries

    class _NoLock:
        def __enter__(self) -> None:
            raise AssertionError("a known config took the registry lock")

        def __exit__(self, *_: object) -> None:
            raise AssertionError("a known config took the registry lock")

    monkeypatch.setattr(_parked_records, "_registry_lock", _NoLock())
    _parked_records.track_live_config(made)
    made.log_client_ip = "truncate"
    made.log_client_ip = "full"
    made.log_client_ip = "truncate"

    assert _parked_records._PRIVATE_MODE_CONFIGS.entries is before
    assert [r() is made for r in before.values()].count(True) == 1


def _opcodes_per_insert(live_size: int) -> float:
    _parked_records._LIVE_CONFIGS = _parked_records._WeakIdentityIndex()
    live: list[_Tracked] = []
    _fill(live, live_size)
    return _opcodes_of(_insert_many(live_size), budget=live_size * 400) / live_size


def test_a_new_config_costs_the_same_at_one_and_at_many_live_configs() -> None:
    per_insert = {size: _opcodes_per_insert(size) for size in (500, 4000, 32000)}

    assert max(per_insert.values()) <= min(per_insert.values()) * 1.5, per_insert


def test_dead_references_are_dropped_within_the_threshold() -> None:
    keep: list[_Tracked] = []
    _fill(keep, 500)
    for _ in range(20000):
        _parked_records.track_live_config(_Tracked())
    entries = _parked_records._LIVE_CONFIGS.entries

    assert len(entries) <= 2 * len(keep) + _parked_records._PRUNE_FLOOR + 1
    assert sum(isinstance(c, _Tracked) for c in _parked_records.live_configs()) == 500


def test_a_prune_rebinds_the_registry_and_leaves_the_old_snapshot_whole() -> None:
    index = _parked_records._LIVE_CONFIGS
    held: list[_Tracked] = []
    while len(index.entries) < index.prune_at and len(held) < 10_000:
        held.append(_Tracked())
        _parked_records.track_live_config(held[-1])
    held.clear()
    snapshot = index.entries
    size_before = len(snapshot)
    dead = [key for key, ref in tuple(snapshot.items()) if ref() is None]
    fresh: list[_Tracked] = []
    limit = 2 * index.prune_at
    while index.entries is snapshot and len(fresh) < limit:
        fresh.append(_Tracked())
        _parked_records.track_live_config(fresh[-1])
    newest = fresh[-1]

    assert len(dead) >= _parked_records._PRUNE_FLOOR - 1, "the plant needs dead refs"
    assert index.entries is not snapshot, "the prune edited the registry in place"
    assert len(snapshot) <= size_before + len(fresh)
    assert len(snapshot) > size_before
    assert all(key in snapshot for key in dead)
    assert all(ref() is not None for ref in index.entries.values())
    assert any(c is newest for c in _parked_records.live_configs())


def test_no_insert_is_lost_when_threads_register_while_the_registry_is_pruned() -> None:
    kept: list[list[_Tracked]] = [[] for _ in range(4)]

    def register(mine: list[_Tracked]) -> None:
        for _ in range(400):
            made = _Tracked()
            _parked_records.track_live_config(made)
            mine.append(made)
            _parked_records.track_live_config(_Tracked())

    threads = [threading.Thread(target=register, args=(mine,)) for mine in kept]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(_BOUND_SECONDS * 4)
    alive = {id(c) for c in _parked_records.live_configs()}

    assert [t.name for t in threads if t.is_alive()] == []
    assert sum(1 for mine in kept for item in mine if id(item) in alive) == 1600


def test_a_config_whose_identity_is_reused_is_registered_afresh() -> None:
    first = _Tracked()
    _parked_records.track_live_config(first)
    index = _parked_records._LIVE_CONFIGS
    stale: weakref.ref[object] = weakref.ref(_Tracked())
    index.entries[id(first)] = stale

    _parked_records.track_live_config(first)

    assert index.entries[id(first)]() is first
