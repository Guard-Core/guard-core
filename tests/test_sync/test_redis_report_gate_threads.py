import sys
import threading

from guard_core.sync.handlers._redis_reconnect_gate import RedisReconnectGate

ROUNDS = 3000
THREADS = 16


def _reports_of_one_round(prime: bool, call: str) -> int:
    gate = RedisReconnectGate()
    if prime:
        gate.report_due()
    answers: list[bool] = []
    start = threading.Barrier(THREADS)

    def worker() -> None:
        start.wait()
        answers.append(getattr(gate, call)())

    threads = [threading.Thread(target=worker) for _ in range(THREADS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    return sum(answers)


def _rounds_with_other_than_one_report(prime: bool, call: str) -> int:
    previous = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        return sum(_reports_of_one_round(prime, call) != 1 for _ in range(ROUNDS))
    finally:
        sys.setswitchinterval(previous)


def test_threads_failing_together_report_the_outage_once() -> None:
    assert _rounds_with_other_than_one_report(False, "report_due") == 0


def test_threads_connecting_together_end_the_report_once() -> None:
    assert _rounds_with_other_than_one_report(True, "report_ended") == 0
