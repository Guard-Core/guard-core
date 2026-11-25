import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers.suspatterns_handler import sus_patterns_handler
from tests.bounded_threads import BARRIER_TIMEOUT_S, BoundedWorkers
from tests.test_sync.test_detection.test_multipart_scan_state import (
    _CONTENT_TYPE,
    _EXPORTED_PATHS,
    is_threat,
    multipart_body,
)


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SyncSecurityConfig())


def test_two_threads_with_different_bodies_each_get_their_own_verdict() -> None:
    attack = multipart_body(600, 599)
    clean = multipart_body(600, None)
    verdicts: dict[str, bool] = {}
    barrier = threading.Barrier(2, timeout=BARRIER_TIMEOUT_S)
    bounded = BoundedWorkers(barrier)

    def worker(name: str, body: bytes, host: str) -> None:
        barrier.wait(BARRIER_TIMEOUT_S)
        verdicts[name] = is_threat(body, host)

    threads = [
        threading.Thread(
            target=bounded.guard(worker), args=("attack", attack, "10.9.4.1")
        ),
        threading.Thread(
            target=bounded.guard(worker), args=("clean", clean, "10.9.4.2")
        ),
    ]
    for thread in threads:
        thread.start()
    bounded.join(threads)

    assert verdicts == {"attack": True, "clean": False}


def test_fifty_mixed_requests_on_an_eight_thread_pool_each_get_their_own_verdict() -> (
    None
):
    attack = multipart_body(600, 599)
    clean = multipart_body(600, None)
    bodies = [attack if index % 2 == 0 else clean for index in range(50)]

    with ThreadPoolExecutor(max_workers=8) as pool:
        verdicts = list(
            pool.map(
                lambda item: is_threat(item[1], f"10.9.5.{item[0]}"),
                enumerate(bodies),
            )
        )

    assert verdicts == [index % 2 == 0 for index in range(50)]


def test_one_thread_serving_requests_in_turn_keeps_no_state_between_them() -> None:
    attack = multipart_body(600, 599)
    clean = multipart_body(600, None)

    verdicts = [
        is_threat(body, f"10.9.6.{index}")
        for index, body in enumerate([attack, clean] * 10)
    ]

    assert verdicts == [index % 2 == 0 for index in range(20)]


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
def test_two_threads_calling_an_exported_helper_never_see_each_others_counts(
    module: object, name: str
) -> None:
    helper = getattr(module, name)
    bodies = [multipart_body(600, 599), multipart_body(600, None)] * 2
    barrier = threading.Barrier(len(bodies), timeout=BARRIER_TIMEOUT_S)

    def scan(item: tuple[int, bytes]) -> bool:
        barrier.wait(BARRIER_TIMEOUT_S)
        index, body = item
        return bool(
            helper(
                body, _CONTENT_TYPE, {"skipme"}, None, f"10.9.10.{index}", "c", None
            )[0]
        )

    with ThreadPoolExecutor(max_workers=len(bodies)) as pool:
        verdicts = list(pool.map(scan, enumerate(bodies)))

    assert verdicts == [True, False, True, False]
