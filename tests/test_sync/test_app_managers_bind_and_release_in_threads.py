import threading

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.app_managers import AppManagers, release_app
from tests.bounded_threads import BoundedWorkers, FastSwitchGate

_THREADS = 8
_ROUNDS = 3000


class _Manager:
    pass


def test_bind_and_release_from_many_threads_leave_no_error_and_a_free_default() -> None:
    managers: AppManagers[_Manager] = AppManagers("pin_threads")
    default = _Manager()
    errors: list[str] = []
    gate = FastSwitchGate(_THREADS)
    bounded = BoundedWorkers(gate.barrier)

    def bind_then_release() -> None:
        gate.wait()
        try:
            for _ in range(_ROUNDS):
                config = SyncSecurityConfig(enable_redis=False)
                managers.bind(config, default, _Manager)
                release_app(config)
        except Exception as error:
            errors.append(repr(error))

    threads = [
        threading.Thread(target=bounded.guard(bind_then_release))
        for _ in range(_THREADS)
    ]
    try:
        for thread in threads:
            thread.start()
        bounded.join(threads)
    finally:
        gate.restore()
    gate.assert_in_effect(_THREADS)
    assert errors == []
    assert (
        managers.bind(SyncSecurityConfig(enable_redis=False), default, _Manager)
        is default
    )
