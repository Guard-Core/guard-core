from guard_core.sync._utils.sampling import PerApp


class _GraceClock:
    """When one app first needed a provider's ranges."""

    def __init__(self) -> None:
        self.first_needed_at: float | None = None

    def clear(self) -> None:
        self.first_needed_at = None


# Per app, not per manager: the module-level manager serves every app on a shared
# prefix, so a manager-wide clock would give an app started later no grace at all.
_GRACE_CLOCKS: PerApp[_GraceClock] = PerApp("cloud_grace", _GraceClock)
