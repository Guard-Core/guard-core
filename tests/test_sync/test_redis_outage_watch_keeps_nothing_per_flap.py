import gc
import weakref
from collections import deque
from collections.abc import Callable, Iterable, Sized
from types import BuiltinFunctionType, FunctionType, MethodType, ModuleType
from typing import TypeVar

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import sampling as sampling_module
from guard_core.sync._utils.app_managers import held_record_of
from guard_core.sync.handlers import _outage_ids as outage_ids_module
from guard_core.sync.handlers import _redis_outage_watch as outage_watch_module
from guard_core.sync.handlers._redis_outage_watch import OutageWatch

_CONTAINERS = (list, dict, set, frozenset, deque, tuple, str, bytes, bytearray)
_ITEMS_WALKED_UP_TO = 256
_DEPTH = 6
_NODE_BUDGET = 20000
_LEAVES = (
    type(None),
    bool,
    int,
    float,
    complex,
    type,
    ModuleType,
    FunctionType,
    BuiltinFunctionType,
    MethodType,
    weakref.ReferenceType,
    TypeVar,
)
_MODULES_WITH_STATE = (outage_watch_module, sampling_module, outage_ids_module)


def _flap_with_opened_and_ended(watch: OutageWatch, config: SyncSecurityConfig) -> None:
    watch.opened(config)
    watch.ended(config)


def _flap_with_the_reporting_pair(
    watch: OutageWatch, config: SyncSecurityConfig
) -> None:
    watch.report_open(config, lambda outage_id: None)
    watch.report_end(config, lambda outage_id: None)


def _attributes_of(owner: object) -> dict[str, object]:
    found: dict[str, object] = dict(getattr(owner, "__dict__", {}))
    for klass in type(owner).__mro__:
        slots = klass.__dict__.get("__slots__", ())
        for name in (slots,) if isinstance(slots, str) else slots:
            if hasattr(owner, name):
                found[name] = getattr(owner, name)
    return found


def _module_state(module: ModuleType) -> dict[str, object]:
    return {
        name: value
        for name, value in vars(module).items()
        if not name.startswith("__") and not isinstance(value, _LEAVES)
    }


def _children_of(value: object) -> dict[str, object]:
    items: Iterable[tuple[object, object]] = ()
    if isinstance(value, dict):
        items = value.items()
    elif isinstance(value, list | tuple | deque):
        items = enumerate(value)
    walked = len(value) <= _ITEMS_WALKED_UP_TO if isinstance(value, Sized) else True
    children = {f"[{key!r}]": item for key, item in items} if walked else {}
    children.update({f".{name}": item for name, item in _attributes_of(value).items()})
    return children


def _walk(roots: dict[str, object]) -> dict[str, int]:
    """Length of every list, dict, set, frozenset, deque, tuple, str, bytes and
    bytearray reachable from the roots by attributes, slots, dict values and list items
    (up to _DEPTH steps), keyed by the path that reached it first."""
    sizes: dict[str, int] = {}
    seen: set[int] = set()
    pending = [(path, value, 0) for path, value in roots.items()]
    while pending:
        path, value, depth = pending.pop()
        if isinstance(value, _LEAVES) or id(value) in seen:
            continue
        seen.add(id(value))
        assert len(seen) < _NODE_BUDGET, (
            f"the walk met more than {_NODE_BUDGET} objects"
        )
        if isinstance(value, _CONTAINERS):
            sizes[path] = len(value)
        if depth < _DEPTH:
            pending.extend(
                (f"{path}{step}", child, depth + 1)
                for step, child in _children_of(value).items()
            )
    return sizes


def _container_sizes(watch: OutageWatch, config: SyncSecurityConfig) -> dict[str, int]:
    """The size of every container the watch keeps, its per-app table owner, the app's
    entry, the held record of the config and the module-level state of the three
    modules that serve it."""
    roots: dict[str, object] = {"watch": watch, "held": held_record_of(config)}
    roots.update(
        {
            f"{module.__name__.rsplit('.', 1)[-1]}.{name}": value
            for module in _MODULES_WITH_STATE
            for name, value in _module_state(module).items()
        }
    )
    gc.collect()
    return _walk(roots)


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
    return [
        f"{name}: {before.get(name)} after {first} flaps, "
        f"{after.get(name)} after {second}"
        for name in sorted(before.keys() | after.keys())
        if before.get(name) != after.get(name)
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


class _Holder:
    def __init__(self) -> None:
        self.items: list[object] = []


class _GrowsAt(OutageWatch):
    """A watch that also keeps one thing, which ``grow`` enlarges on every outage."""

    def __init__(self, kind: str) -> None:
        super().__init__(kind)
        self._set_up()

    def _set_up(self) -> None:
        raise NotImplementedError

    def grow(self) -> None:
        raise NotImplementedError

    def opened(self, config: object) -> bool:
        self.grow()
        return super().opened(config)


class _ListsEveryOutage(_GrowsAt):
    def _set_up(self) -> None:
        self._every_outage: list[object] = []

    def grow(self) -> None:
        self._every_outage.append(object())


class _KeepsTheLastFiveOutages(_GrowsAt):
    def _set_up(self) -> None:
        self._recent: deque[object] = deque(maxlen=5)

    def grow(self) -> None:
        self._recent.append(object())


class _ListsInANestedDictValue(_GrowsAt):
    def _set_up(self) -> None:
        self._by_kind: dict[str, list[object]] = {"outage": []}

    def grow(self) -> None:
        self._by_kind["outage"].append(object())


class _GrowsATuple(_GrowsAt):
    def _set_up(self) -> None:
        self._seen: tuple[object, ...] = ()

    def grow(self) -> None:
        self._seen = (*self._seen, object())


class _GrowsAString(_GrowsAt):
    def _set_up(self) -> None:
        self._log = ""

    def grow(self) -> None:
        self._log += "x"


class _GrowsABytearray(_GrowsAt):
    def _set_up(self) -> None:
        self._raw = bytearray()

    def grow(self) -> None:
        self._raw.extend(b"x")


class _ListsInTheTableOwnersUnheldEntry(_GrowsAt):
    def _set_up(self) -> None:
        pass

    def grow(self) -> None:
        self._outages._unheld.__dict__.setdefault("log", []).append(object())


class _HoldsAnObjectThatListsEveryOutage(_GrowsAt):
    def _set_up(self) -> None:
        self._holder = _Holder()

    def grow(self) -> None:
        self._holder.items.append(object())


class _ListsInAModuleLevelList(_GrowsAt):
    def _set_up(self) -> None:
        pass

    def grow(self) -> None:
        vars(outage_watch_module)["_PLANTED_PER_FLAP"].append(object())


class _ListsTwoLevelsDeep(_GrowsAt):
    def _set_up(self) -> None:
        self._outer = {"inner": _Holder()}

    def grow(self) -> None:
        self._outer["inner"].items.append(object())


def _grew(watch: OutageWatch) -> list[str]:
    return _containers_that_grew(watch, _flap_with_opened_and_ended, 1001, 5001)


def test_a_watch_that_lists_every_outage_is_named_with_both_sizes() -> None:
    assert _grew(_ListsEveryOutage("flap-leaky")) == [
        "watch._every_outage: 1001 after 1001 flaps, 5001 after 5001"
    ]


def test_a_fixed_size_structure_is_not_growth() -> None:
    assert _grew(_KeepsTheLastFiveOutages("flap-fixed")) == []


@pytest.mark.parametrize(
    ("watch_class", "path"),
    [
        (_ListsInANestedDictValue, "watch._by_kind['outage']"),
        (_GrowsATuple, "watch._seen"),
        (_GrowsAString, "watch._log"),
        (_GrowsABytearray, "watch._raw"),
        (_ListsInTheTableOwnersUnheldEntry, "watch._outages._unheld.log"),
        (_HoldsAnObjectThatListsEveryOutage, "watch._holder.items"),
        (_ListsTwoLevelsDeep, "watch._outer['inner'].items"),
    ],
)
def test_each_shape_of_growth_is_named_by_its_path(
    watch_class: type[_GrowsAt], path: str
) -> None:
    grew = _grew(watch_class("flap-shape"))

    assert len(grew) == 1
    assert grew[0].startswith(f"{path}: ")
    assert " after 1001 flaps, " in grew[0]


def test_a_module_level_list_that_grows_is_named_by_its_module_and_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(outage_watch_module, "_PLANTED_PER_FLAP", [], raising=False)

    grew = _grew(_ListsInAModuleLevelList("flap-module"))

    assert grew == [
        "_redis_outage_watch._PLANTED_PER_FLAP: 1001 after 1001 flaps, 5001 after 5001"
    ]


def test_the_two_level_growth_names_its_path_and_both_sizes() -> None:
    assert _grew(_ListsTwoLevelsDeep("flap-deep")) == [
        "watch._outer['inner'].items: 1001 after 1001 flaps, 5001 after 5001"
    ]
