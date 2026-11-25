import threading

from guard_core.sync.handlers.cloud_handler import cloud_handler
from tests.test_sync.conftest import (
    _reset_cloud_handler,
)

_SENTINEL = object()
_DEFAULTS = {
    "_switch_failures": 0,
    "_switch_retry_at": 0.0,
    "_switch_retry_store": None,
    "_switch_stash": None,
    "_switch_outage_id": None,
    "store_switched": False,
}
_READS = ("_switch_reads", "_switch_read")


def test_the_fixture_reset_clears_every_switch_field_of_the_singleton() -> None:
    held_by_a_dead_test = threading.Lock()
    held_by_a_dead_test.acquire()
    state = vars(cloud_handler)
    state["_switch_lock"] = held_by_a_dead_test
    state.update(
        {
            name: _SENTINEL
            for name in (*_DEFAULTS, *_READS)
            if name in _DEFAULTS or name in state
        }
    )

    _reset_cloud_handler()

    assert {name: state.get(name) for name in _DEFAULTS} == _DEFAULTS
    assert not cloud_handler._switch_lock.locked()
    assert not any(state.get(name) for name in _READS)
    known = {*_DEFAULTS, *_READS, "_switch_lock"}
    assert {n for n in state if n.startswith("_switch")} <= known
