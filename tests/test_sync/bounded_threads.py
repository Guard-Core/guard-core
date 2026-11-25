import math
import sys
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


class FastSwitchGate:
    """A start gate that sets a tiny switch interval only once every party is parked.

    Under the coverage tracer on Python 3.10 a thread switch inside threading's
    start-up (``sys.settrace`` in ``_bootstrap_inner``) raises RuntimeError and
    the thread dies before its body. Every party, workers and a main thread
    that takes part, calls ``wait`` first: the barrier's action sets the
    interval after all parties are past start-up and before any is released.
    Each party then records the interval it sees, so ``assert_in_effect``
    proves the race ran under it.
    """

    def __init__(self, parties: int, interval: float = 1e-6) -> None:
        self.interval = interval
        self._previous = sys.getswitchinterval()
        self.barrier = threading.Barrier(
            parties, self._switch_fast, timeout=BARRIER_TIMEOUT_S
        )
        self._seen: list[float] = []

    def _switch_fast(self) -> None:
        sys.setswitchinterval(self.interval)

    def wait(self) -> None:
        self.barrier.wait(BARRIER_TIMEOUT_S)
        self._seen.append(sys.getswitchinterval())

    def restore(self) -> None:
        sys.setswitchinterval(self._previous)

    def assert_in_effect(self, parties: int) -> None:
        in_effect = [math.isclose(seen, self.interval) for seen in self._seen]
        assert in_effect == [True] * parties, (
            f"switch interval {self.interval} not in effect for every party: "
            f"{self._seen}"
        )


def assert_task_finished(task: object, waited: float = BARRIER_TIMEOUT_S) -> None:
    """After a bounded wait (wait_for on a task, join on a thread or a process);
    ``waited`` is the bound that wait had, for the message."""
    is_alive = getattr(task, "is_alive", None)
    done = getattr(task, "done", None)
    if callable(is_alive):
        assert not is_alive(), f"{task!r} still running after {waited}s"
    elif callable(done):
        assert done(), f"{task!r} not finished after {waited}s"
    else:
        raise TypeError(f"not a thread or a task: {task!r}")
