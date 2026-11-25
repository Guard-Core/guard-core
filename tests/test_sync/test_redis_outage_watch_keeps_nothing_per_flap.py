from collections import deque
from collections.abc import Callable
from typing import Any

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers._redis_outage_watch import OutageWatch

_CONTAINERS = (list, dict, set, frozenset, deque)


def _flap_with_opened_and_ended(watch: OutageWatch, config: SyncSecurityConfig) -> None:
    watch.opened(config)
    watch.ended(config)


def _flap_with_the_reporting_pair(
    watch: OutageWatch, config: SyncSecurityConfig
) -> None:
    watch.report_open(config, lambda outage_id: None)
    watch.report_end(config, lambda outage_id: None)


def _container_sizes(watch: OutageWatch, config: SyncSecurityConfig) -> dict[str, int]:
    """The size of every list, dict, set or deque the watch keeps: attributes of the
    watch, of its per-app table owner and of the app's own table entry."""
    holders: dict[str, Any] = {"watch": watch}
    for name, value in vars(watch).items():
        if hasattr(value, "for_app"):
            holders[f"watch.{name}"] = value
            holders[f"watch.{name}.entry"] = value.for_app(config)
    return {
        f"{holder}.{name}": len(value)
        for holder, owner in holders.items()
        for name, value in vars(owner).items()
        if isinstance(value, _CONTAINERS)
    }


def _containers_that_grew(
    watch: OutageWatch,
    flap: Callable[[OutageWatch, SyncSecurityConfig], None],
    first: int,
    second: int,
) -> list[str]:
    config = SyncSecurityConfig()
    for _ in range(first):
        flap(watch, config)
    before = _container_sizes(watch, config)
    for _ in range(second - first):
        flap(watch, config)
    after = _container_sizes(watch, config)
    assert before.keys() == after.keys()
    return [
        f"{name}: {before[name]} after {first} flaps, {after[name]} after {second}"
        for name in before
        if before[name] != after[name]
    ]


def test_the_outage_watch_keeps_no_container_that_grows_with_flaps() -> None:
    watch = OutageWatch("flap-growth")

    assert _containers_that_grew(watch, _flap_with_opened_and_ended, 1001, 5001) == []
    assert watch.outages == 0


def test_the_reporting_pair_keeps_no_container_that_grows_with_flaps() -> None:
    watch = OutageWatch("flap-growth-reported")

    assert _containers_that_grew(watch, _flap_with_the_reporting_pair, 1001, 5001) == []
    assert watch.outages == 0


def test_the_measure_sees_the_containers_of_the_watch_and_its_table() -> None:
    watch = OutageWatch("flap-measure")
    config = SyncSecurityConfig()
    _flap_with_opened_and_ended(watch, config)

    assert "watch._outages._tables" in _container_sizes(watch, config)


class _ListsEveryOutage(OutageWatch):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self._every_outage: list[object] = []

    def opened(self, config: object) -> bool:
        self._every_outage.append(object())
        return super().opened(config)


class _KeepsTheLastFiveOutages(OutageWatch):
    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self._recent: deque[object] = deque(maxlen=5)

    def opened(self, config: object) -> bool:
        self._recent.append(object())
        return super().opened(config)


def test_a_watch_that_lists_every_outage_is_named_with_both_sizes() -> None:
    grew = _containers_that_grew(
        _ListsEveryOutage("flap-leaky"), _flap_with_opened_and_ended, 1001, 5001
    )

    assert grew == ["watch._every_outage: 1001 after 1001 flaps, 5001 after 5001"]


def test_a_fixed_size_structure_is_not_growth() -> None:
    grew = _containers_that_grew(
        _KeepsTheLastFiveOutages("flap-fixed"),
        _flap_with_opened_and_ended,
        1001,
        5001,
    )

    assert grew == []
