import fcntl
import os
import signal
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

from guard_core.sync.detection_engine import _redos_limited_child as limited_child

_BOUND_SECONDS = 20.0
_REAL_PIPE = os.pipe
_READ_ALL = "import sys\nprint(sys.stdin.read().count('x'))\n"
_NEVER_READS = (
    limited_child.CPU_LIMIT_PRELUDE
    + "cpu_limit = 0.5\nheartbeat = 0.25\narm()\nwhile True:\n    pass\n"
)


def _pipe_with_room(room: int, made: list[tuple[int, int]]) -> Callable[[], Any]:
    # The first pipe made is run_limited_child's stdin pipe; later ones are real.
    def make() -> tuple[int, int]:
        if made:
            return _REAL_PIPE()
        read_fd, write_fd = _REAL_PIPE()
        flags = fcntl.fcntl(write_fd, fcntl.F_GETFL)
        fcntl.fcntl(write_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
        try:
            while True:
                os.write(write_fd, b"\0" * 64)
        except BlockingIOError:
            pass
        os.read(read_fd, room)
        fcntl.fcntl(write_fd, fcntl.F_SETFL, flags)
        made.append((read_fd, write_fd))
        return read_fd, write_fd

    return make


def _run_with_pipe_room(
    monkeypatch: pytest.MonkeyPatch, script: str, payload: str, room: int = 512
) -> tuple[bool, limited_child.ChildResult | None, int, int]:
    made: list[tuple[int, int]] = []
    outcome: list[limited_child.ChildResult | None] = []
    monkeypatch.setattr(os, "pipe", _pipe_with_room(room, made))
    threads_before = threading.active_count()
    caller = threading.Thread(
        target=lambda: outcome.append(
            limited_child.run_limited_child(script, payload, 0.5)
        ),
        daemon=True,
    )
    caller.start()
    caller.join(_BOUND_SECONDS)
    finished = not caller.is_alive()
    if not finished and made:
        # Release a blocked writer so the stranded caller ends instead of leaking.
        os.read(made[0][0], 65536)
        caller.join(_BOUND_SECONDS)
    monkeypatch.setattr(os, "pipe", _REAL_PIPE)
    return (
        finished,
        outcome[0] if outcome else None,
        threads_before,
        (threading.active_count()),
    )


@pytest.mark.skipif(not hasattr(fcntl, "F_SETFL"), reason="POSIX pipes only")
def test_a_pipe_with_less_room_than_the_payload_does_not_block_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finished, result, before, after = _run_with_pipe_room(
        monkeypatch, _READ_ALL, "x" * 4096
    )
    assert finished
    assert result is not None
    assert result.stdout.strip() == "4096"
    assert after == before


@pytest.mark.skipif(not hasattr(fcntl, "F_SETFL"), reason="POSIX pipes only")
def test_a_payload_that_fits_the_pipe_room_still_reaches_the_child(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    finished, result, before, after = _run_with_pipe_room(
        monkeypatch, _READ_ALL, "x" * 512
    )
    assert finished
    assert result is not None
    assert result.stdout.strip() == "512"
    assert after == before


@pytest.mark.skipif(
    not (hasattr(fcntl, "F_SETFL") and hasattr(signal, "setitimer")),
    reason="POSIX pipes and CPU timers only",
)
def test_a_child_that_never_reads_its_payload_ends_by_its_cpu_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    started = time.monotonic()
    finished, result, before, after = _run_with_pipe_room(
        monkeypatch, _NEVER_READS, "x" * 4096
    )
    assert finished
    assert result is not None
    assert limited_child.killed_by_cpu_limit(result)
    assert time.monotonic() - started < _BOUND_SECONDS
    assert after == before
