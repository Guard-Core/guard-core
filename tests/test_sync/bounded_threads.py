import threading
import traceback
from collections.abc import Callable, Sequence
from typing import Any

# At least 10 times the slowest start of a 32-thread test measured under the
# coverage tracer on Python 3.10 (8.7 s). A barrier or a join that waits longer
# means a worker died before it, so the wait fails loudly instead of hanging CI.
BARRIER_TIMEOUT_S = 60.0


class BoundedWorkers:
    """Runs worker bodies so a dead worker fails the test by name, never hangs it.

    A body that raises is recorded (thread name, repr, traceback) and every
    barrier is aborted, so the workers parked on it wake with
    BrokenBarrierError at once. ``join`` then fails the test, naming each
    worker that raised, each that died before its body ran and each that is
    still alive after the timeout.
    """

    def __init__(self, *barriers: threading.Barrier) -> None:
        self._barriers = barriers
        self._lock = threading.Lock()
        self._started: set[str] = set()
        self._failures: list[tuple[str, str]] = []

    def guard(self, body: Callable[..., Any]) -> Callable[..., None]:
        def run(*args: object) -> None:
            name = threading.current_thread().name
            with self._lock:
                self._started.add(name)
            try:
                body(*args)
            except BaseException as error:
                with self._lock:
                    self._failures.append(
                        (name, f"{error!r}\n{traceback.format_exc()}")
                    )
                for barrier in self._barriers:
                    barrier.abort()

        return run

    def join(self, threads: Sequence[threading.Thread]) -> None:
        for thread in threads:
            thread.join(timeout=BARRIER_TIMEOUT_S)
            assert not thread.is_alive(), (
                f"worker {thread.name} still running after {BARRIER_TIMEOUT_S}s"
            )
        never_started = [t.name for t in threads if t.name not in self._started]
        assert not never_started, f"workers died before their body ran: {never_started}"
        assert not self._failures, "workers raised:\n" + "\n".join(
            f"{name}: {detail}" for name, detail in self._failures
        )
