import sys
import threading

from guard_core.sync.handlers._redis_reconnect_gate import RedisReconnectGate
from tests.bounded_threads import BARRIER_TIMEOUT_S, BoundedWorkers

ROUNDS = 3000
THREADS = 16


def _reports_of_one_round(prime: bool, call: str) -> int:
    gate = RedisReconnectGate()
    if prime:
        gate.report_due()
    answers: list[bool] = []
    previous = sys.getswitchinterval()

    def switch_fast() -> None:
        sys.setswitchinterval(1e-6)

    # The tiny interval starts at the barrier, once every thread is past start-up:
    # under the coverage tracer on 3.10 a switch inside threading's start-up
    # raises RuntimeError and that thread never reaches the barrier.
    start = threading.Barrier(THREADS, switch_fast, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(start)

    def worker() -> None:
        start.wait(BARRIER_TIMEOUT_S)
        answers.append(getattr(gate, call)())

    threads = [threading.Thread(target=bounded.guard(worker)) for _ in range(THREADS)]
    try:
        for thread in threads:
            thread.start()
        bounded.join(threads)
    finally:
        sys.setswitchinterval(previous)
    return sum(answers)


def _rounds_with_other_than_one_report(prime: bool, call: str) -> int:
    return sum(_reports_of_one_round(prime, call) != 1 for _ in range(ROUNDS))


def test_threads_failing_together_report_the_outage_once() -> None:
    assert _rounds_with_other_than_one_report(False, "report_due") == 0


def test_threads_connecting_together_end_the_report_once() -> None:
    assert _rounds_with_other_than_one_report(True, "report_ended") == 0
