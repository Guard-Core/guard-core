import functools
import subprocess
import sys
import types
from pathlib import Path
from unittest.mock import patch

import pytest

from guard_core._utils import sampling
from guard_core.sync._utils import sampling as sync_sampling
from tests import singleton_shadow_guard

_PROBE_MODULE = "guard_core._shadow_probe"


class _Shared:
    def __init__(self) -> None:
        self.state = 0

    def method(self) -> int:
        return 1

    @staticmethod
    def static_method() -> int:
        return 1

    @classmethod
    def class_method(cls) -> int:
        return 1

    @functools.cached_property
    def cached(self) -> int:
        return 1


class _Slotted:
    __slots__ = ("held",)


@pytest.fixture
def shared(monkeypatch: pytest.MonkeyPatch) -> _Shared:
    instance = _Shared()
    module = types.ModuleType(_PROBE_MODULE)
    module.__dict__["shared"] = instance
    module.__dict__["slotted"] = _Slotted()
    monkeypatch.setitem(sys.modules, _PROBE_MODULE, module)
    return instance


def test_a_method_patched_on_the_instance_with_monkeypatch_is_named(
    shared: _Shared,
) -> None:
    before = singleton_shadow_guard.snapshot()

    with pytest.MonkeyPatch.context() as patcher:
        patcher.setattr(shared, "method", lambda: 2)

    assert singleton_shadow_guard.method_shadows_since(before) == [
        f"{_PROBE_MODULE}.shared.method"
    ]


@pytest.mark.parametrize("name", ["method", "static_method", "class_method"])
def test_every_kind_of_class_function_left_on_the_instance_is_named(
    shared: _Shared, name: str
) -> None:
    before = singleton_shadow_guard.snapshot()

    setattr(shared, name, getattr(shared, name))

    assert singleton_shadow_guard.method_shadows_since(before) == [
        f"{_PROBE_MODULE}.shared.{name}"
    ]


def test_a_bound_method_stored_under_a_new_name_is_named(shared: _Shared) -> None:
    before = singleton_shadow_guard.snapshot()

    shared.__dict__["late"] = shared.method

    assert singleton_shadow_guard.method_shadows_since(before) == [
        f"{_PROBE_MODULE}.shared.late"
    ]


def test_the_two_patches_that_remove_the_key_again_are_not_named(
    shared: _Shared,
) -> None:
    before = singleton_shadow_guard.snapshot()

    with pytest.MonkeyPatch.context() as patcher:
        patcher.setitem(vars(shared), "method", lambda: 2)
    with patch.object(shared, "method", lambda: 3):
        assert shared.method() == 3

    assert vars(shared) == {"state": 0}
    assert singleton_shadow_guard.method_shadows_since(before) == []


def test_state_and_cached_values_are_product_state_and_are_not_named(
    shared: _Shared,
) -> None:
    before = singleton_shadow_guard.snapshot()

    shared.state = 5
    shared.__dict__["config"] = object()
    assert shared.cached == 1

    assert "cached" in vars(shared)
    assert singleton_shadow_guard.method_shadows_since(before) == []


def test_an_object_that_was_not_held_at_the_snapshot_is_not_named(
    shared: _Shared, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = singleton_shadow_guard.snapshot()
    late = _Shared()
    late.__dict__["method"] = late.method
    monkeypatch.setitem(sys.modules[_PROBE_MODULE].__dict__, "late", late)

    assert singleton_shadow_guard.method_shadows_since(before) == []
    assert singleton_shadow_guard.snapshot()[id(late)][0] == f"{_PROBE_MODULE}.late"


def test_a_slotted_object_has_no_instance_dict_to_shadow(shared: _Shared) -> None:
    assert not any(
        name == f"{_PROBE_MODULE}.slotted"
        for name, _, _ in singleton_shadow_guard.snapshot().values()
    )


@pytest.mark.parametrize("module", [sampling, sync_sampling])
def test_every_live_per_app_is_watched_in_both_trees(
    module: types.ModuleType,
) -> None:
    per_app = module.PerApp("shadow_probe", module.WarnedKeys)

    names = {
        id(obj): name for name, obj, _ in singleton_shadow_guard.snapshot().values()
    }

    assert names[id(per_app)].startswith(module.__name__.rpartition(".")[0])


def test_the_guard_is_registered_for_every_test_of_the_tree(
    request: pytest.FixtureRequest,
) -> None:
    hooks = request.config.pluginmanager.hook
    for hook, guard in (
        (hooks.pytest_runtest_setup, singleton_shadow_guard.pytest_runtest_setup),
        (hooks.pytest_runtest_teardown, singleton_shadow_guard.pytest_runtest_teardown),
    ):
        assert guard in [impl.function for impl in hook.get_hookimpls()]


_CONFTEST = """\
from tests import singleton_shadow_guard

pytest_runtest_setup = singleton_shadow_guard.pytest_runtest_setup
pytest_runtest_teardown = singleton_shadow_guard.pytest_runtest_teardown
"""
_PATCHED = {
    "the dotted string": (
        'monkeypatch.setattr("guard_core.handlers.ipban_handler.ip_ban_manager.'
        '_ban_ip_escalating", fake)'
    ),
    "the object": ("monkeypatch.setattr(ip_ban_manager, '_ban_ip_escalating', fake)"),
}
_KEPT = {
    "the instance dict": (
        "monkeypatch.setitem(vars(ip_ban_manager), '_ban_ip_escalating', fake)"
    ),
    "the class": ("monkeypatch.setattr(IPBanManager, '_ban_ip_escalating', fake)"),
}
_PLANTED_TEST = """\
from guard_core.handlers.ipban_handler import IPBanManager, ip_ban_manager


def fake(*args, **kwargs):
    return None


def test_the_polluter(monkeypatch):
    {patch}
"""


def _run_planted(tmp_path: Path, patch_line: str) -> subprocess.CompletedProcess[str]:
    (tmp_path / "conftest.py").write_text(_CONFTEST)
    (tmp_path / "test_planted.py").write_text(_PLANTED_TEST.format(patch=patch_line))
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            "--rootdir",
            str(tmp_path),
            "-q",
            "test_planted.py",
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.mark.parametrize("kind", list(_PATCHED))
def test_a_test_that_leaves_a_patched_method_fails_by_name(
    tmp_path: Path, kind: str
) -> None:
    result = _run_planted(tmp_path, _PATCHED[kind])

    assert result.returncode != 0, result.stdout
    assert "ERROR at teardown of test_the_polluter" in result.stdout
    assert "ip_ban_manager._ban_ip_escalating" in result.stdout


_SESSION_CONFTEST = (
    _CONFTEST
    + """\

from guard_core.handlers.ipban_handler import ip_ban_manager


def pytest_runtest_logfinish(nodeid, location):
    vars(ip_ban_manager)["_ban_ip_escalating"] = ip_ban_manager._ban_ip_escalating


def pytest_sessionfinish(session, exitstatus):
    singleton_shadow_guard.fail_the_session_on_leaks(session)
"""
)


def test_a_method_left_between_tests_fails_the_session(tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text(_SESSION_CONFTEST)
    (tmp_path / "test_planted.py").write_text("def test_nothing():\n    pass\n")

    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode != 0, result.stdout
    assert "ip_ban_manager._ban_ip_escalating" in result.stdout + result.stderr


_SCOPED_CONFTEST = (
    _CONFTEST
    + """
def pytest_sessionfinish(session, exitstatus):
    singleton_shadow_guard.fail_the_session_on_leaks(session)
"""
)
_SCOPED_HEAD = """\
from unittest.mock import patch

import pytest

from guard_core.handlers.ipban_handler import ip_ban_manager


def fake(*args, **kwargs):
    return False


@pytest.fixture(scope="module")
def held_patch():
    with patch.object(ip_ban_manager, "is_ip_banned", fake):
        yield
"""
_SCOPED = {
    "an undone module-scoped patch.object fixture": (
        """
def test_first(held_patch):
    assert ip_ban_manager.is_ip_banned("203.0.113.5") is False


def test_last(held_patch):
    assert ip_ban_manager.is_ip_banned("203.0.113.6") is False
"""
    ),
    "a module-scoped fixture that leaves its patch in place": (
        """
@pytest.fixture(scope="module")
def leaves_it():
    vars(ip_ban_manager)["initialize_agent"] = fake
    yield


def test_first(held_patch, leaves_it):
    pass


def test_last(held_patch, leaves_it):
    pass
"""
    ),
    "a function-scoped fixture polluter": (
        """
@pytest.fixture
def pollutes(monkeypatch):
    monkeypatch.setattr(ip_ban_manager, "initialize_agent", fake)


def test_first(held_patch):
    pass


def test_last(held_patch, pollutes):
    pass
"""
    ),
    "a body polluter": (
        """
def test_first(held_patch):
    pass


def test_last(held_patch, monkeypatch):
    monkeypatch.setattr(ip_ban_manager, "initialize_agent", fake)
"""
    ),
}


def _run_scoped(tmp_path: Path, kind: str) -> tuple[int, str]:
    (tmp_path / "conftest.py").write_text(_SCOPED_CONFTEST)
    (tmp_path / "test_planted.py").write_text(_SCOPED_HEAD + _SCOPED[kind])
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", "-q"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    return result.returncode, result.stdout + result.stderr


def test_a_patch_a_wider_scope_fixture_undoes_is_silent_on_every_test(
    tmp_path: Path,
) -> None:
    code, out = _run_scoped(tmp_path, "an undone module-scoped patch.object fixture")

    assert code == 0, out
    assert "2 passed" in out


@pytest.mark.parametrize(
    "kind", ["a function-scoped fixture polluter", "a body polluter"]
)
def test_a_polluter_of_the_test_is_named_next_to_a_module_fixture(
    tmp_path: Path, kind: str
) -> None:
    code, out = _run_scoped(tmp_path, kind)

    assert code != 0, out
    assert "ERROR at teardown of test_last" in out
    assert "ip_ban_manager.initialize_agent" in out
    assert "test_first" not in out.split("short test summary")[-1]


def test_a_wider_scope_patch_left_in_place_is_listed_at_session_end(
    tmp_path: Path,
) -> None:
    code, out = _run_scoped(
        tmp_path, "a module-scoped fixture that leaves its patch in place"
    )

    assert code != 0, out
    assert "ERROR at teardown" not in out
    assert "patched methods the session left" in out
    assert "ip_ban_manager.initialize_agent" in out


@pytest.mark.parametrize("kind", list(_KEPT))
def test_a_test_that_patches_without_a_shadow_passes(tmp_path: Path, kind: str) -> None:
    result = _run_planted(tmp_path, _KEPT[kind])

    assert result.returncode == 0, result.stdout
