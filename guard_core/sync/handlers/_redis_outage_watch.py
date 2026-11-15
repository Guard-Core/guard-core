import threading

from guard_core.sync._utils.sampling import PerApp


class _Outage:
    def __init__(self) -> None:
        self.down = False

    def clear(self) -> None:
        self.down = False


class OutageWatch:
    """Which failure opens a Redis outage and which success ends it, per app.

    ``opened`` is true for the first failure after a success, so a caller logs the
    outage once however many requests fail during it; ``ended`` is true for the first
    success after that failure, so it logs the recovery once. A caller skips
    ``ended`` while ``outages``, how many apps are in an outage, is zero.
    """

    def __init__(self, kind: str) -> None:
        self._outages: PerApp[_Outage] = PerApp(f"redis_outage:{kind}", _Outage)
        self._lock = threading.Lock()
        # shortcut: an app freed during an outage leaves the count above zero, so
        # later successes look their app up; correct, a little slower, until restart.
        self.outages = 0

    def opened(self, config: object) -> bool:
        outage = self._outages.for_app(config)
        with self._lock:
            if outage.down:
                return False
            outage.down = True
            self.outages += 1
            return True

    def ended(self, config: object) -> bool:
        if not self.outages:
            return False
        outage = self._outages.for_app(config)
        with self._lock:
            if not outage.down:
                return False
            outage.down = False
            self.outages -= 1
            return True
