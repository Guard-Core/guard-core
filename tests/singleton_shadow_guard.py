"""Fails the test that leaves a patched method on a guard_core module-level object.

``monkeypatch.setattr(instance, "method", fake)`` saves the bound method and its undo
puts that bound method back on the instance, which then shadows every later patch of the
class. The guard never repairs: it names the test, so the polluter is fixed."""

import inspect
import re
import sys
from collections.abc import Generator
from types import BuiltinFunctionType, FunctionType, MethodType, ModuleType

import pytest

_UNWATCHED = (ModuleType, type, FunctionType, BuiltinFunctionType)
_PLAIN_TYPES = frozenset(
    {str, int, float, bool, bytes, tuple, list, dict, set, frozenset, type(None)}
    | {re.Pattern}
)
_METHOD_KINDS = (FunctionType, staticmethod, classmethod)
_MISSING = object()

Snapshot = dict[int, tuple[str, object, frozenset[str]]]

_this_test: Snapshot = {}
_still_patched: dict[tuple[int, str], object] = {}
_this_session: Snapshot | None = None


def _instance_dict(obj: object) -> dict[str, object] | None:
    try:
        found = vars(obj)
    except TypeError:
        return None
    return found if isinstance(found, dict) else None


def watched() -> dict[int, tuple[str, object]]:
    """Every object a guard_core module holds under a name that has an instance dict,
    read afresh: a fixture swaps objects and a late import adds them. A WeakSet of
    PerApp (``_PER_APPS``) adds each live one."""
    found: dict[int, tuple[str, object]] = {}
    for module_name, module in tuple(sys.modules.items()):
        if module is None or not (
            module_name == "guard_core" or module_name.startswith("guard_core.")
        ):
            continue
        for attr, obj in tuple(vars(module).items()):
            if (
                type(obj) in _PLAIN_TYPES
                or attr.startswith("__")
                or isinstance(obj, _UNWATCHED)
            ):
                continue
            if _instance_dict(obj) is not None:
                found.setdefault(id(obj), (f"{module_name}.{attr}", obj))
        for per_app in tuple(vars(module).get("_PER_APPS", ())):
            if _instance_dict(per_app) is not None:
                found.setdefault(id(per_app), (f"{module_name}._PER_APPS", per_app))
    return found


def snapshot() -> Snapshot:
    return {
        key: (name, obj, frozenset(vars(obj))) for key, (name, obj) in watched().items()
    }


def _is_a_patched_method(obj: object, attr: str) -> bool:
    if isinstance(vars(obj).get(attr), MethodType):
        return True
    return isinstance(inspect.getattr_static(type(obj), attr, None), _METHOD_KINDS)


def new_keys_since(before: Snapshot) -> dict[tuple[int, str], object]:
    """Every key an object ``before`` held has gained since, with its value."""
    return {
        (key, attr): vars(obj)[attr]
        for key, (_, obj, held) in before.items()
        for attr in vars(obj).keys() - held
    }


def method_shadows_since(
    before: Snapshot, still_patched: dict[tuple[int, str], object] | None = None
) -> list[str]:
    """The keys that are new in the instance dict of an object ``before`` held, whose
    class holds a function, staticmethod or classmethod under the name or whose value
    is a bound method, except a key ``still_patched`` holds with the identical value
    (a wider-scoped fixture's patch, still active). The objects ``before`` holds are
    read directly, so one a fixture swapped out of its module is still checked. A
    cached_property and a plain data attribute (config, redis_handler, a switch) are
    product state and are not reported; an object that was not in ``before`` is
    watched from the next snapshot on."""
    active = still_patched or {}
    return sorted(
        f"{before[key][0]}.{attr}"
        for (key, attr), value in new_keys_since(before).items()
        if active.get((key, attr), _MISSING) is not value
        and _is_a_patched_method(before[key][1], attr)
    )


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> Generator[None, None, None]:
    # S0 before setup (the session baseline is the first one), S1 after it: a key the
    # setup added is a patch a fixture holds for its scope, and is not reported at
    # teardown while it is still the same object. A function-scoped fixture that
    # leaves one behind adds a key that is no longer there after its undo, or is the
    # bound method an undo put back, which is new against S0 and is named.
    global _this_test, _still_patched, _this_session
    _this_test = snapshot()
    if _this_session is None:
        _this_session = _this_test
    try:
        yield
    finally:
        _still_patched = new_keys_since(_this_test)


@pytest.hookimpl(wrapper=True, trylast=True)
def pytest_runtest_teardown(item: pytest.Item) -> Generator[None, None, None]:
    # after the yield every fixture finalizer has run, monkeypatch's undo included
    yield
    leaks = method_shadows_since(_this_test, _still_patched)
    if leaks:
        pytest.fail(
            f"{item.nodeid} left a patched method on a shared object: "
            + ", ".join(leaks)
            + ". Patch the class, use unittest.mock.patch.object on the instance or "
            "monkeypatch.setitem(vars(instance), name, value).",
            pytrace=False,
        )


def fail_the_session_on_leaks(session: pytest.Session) -> None:
    if _this_session is None:
        return
    leaks = method_shadows_since(_this_session)
    if leaks:
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
        sys.stderr.write(
            f"\npatched methods the session left on shared objects: {leaks}\n"
        )
