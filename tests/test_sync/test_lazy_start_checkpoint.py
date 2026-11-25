import threading

import pytest

from guard_core.sync.handlers._background_stop import (
    LAZY_START_STOP,
    LazyStartStopped,
    lazy_start_checkpoint,
)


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
