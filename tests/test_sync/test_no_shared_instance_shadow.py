import ast
import functools
import importlib
import inspect
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

_ROOT = next(
    parent
    for parent in Path(__file__).resolve().parents
    if (parent / "pyproject.toml").is_file()
)


@functools.cache
def _shared_instance_of(cls: type) -> object | None:
    """What calling ``cls`` with no arguments answers when that is the one shared
    instance the class keeps in ``_instance`` (``SecurityHeadersManager()`` is
    ``security_headers_manager``); ``None`` for a class that builds a new object or
    needs arguments."""
    shared: object | None = getattr(cls, "_instance", None)
    if shared is None or not isinstance(shared, cls):
        return None
    try:
        return shared if cls() is shared else None
    except Exception:
        return None


def _resolve(node: ast.expr, objects: dict[str, object]) -> object | None:
    if isinstance(node, ast.Name):
        return objects.get(node.id)
    if isinstance(node, ast.Call):
        callee = _resolve(node.func, objects)
        return _shared_instance_of(callee) if isinstance(callee, type) else None
    if isinstance(node, ast.Attribute):
        owner = _resolve(node.value, objects)
        found: object | None = (
            None if owner is None else getattr(owner, node.attr, None)
        )
        return found
    return None


def _resolve_dotted(path: str) -> tuple[object | None, str]:
    """The object a dotted path names before its last attribute, and that attribute;
    ``None`` for the object when a name on the way is missing."""
    *owner, attr = path.split(".")
    for end in range(len(owner), 0, -1):
        try:
            found: object | None = importlib.import_module(".".join(owner[:end]))
        except ModuleNotFoundError:
            continue
        for name in owner[end:]:
            found = getattr(found, name, None)
        return found, attr
    return None, attr


def _is_a_guard_core_class_function(attr: str) -> bool:
    return any(
        isinstance(vars(cls).get(attr), types.FunctionType)
        for name, module in tuple(sys.modules.items())
        if name.startswith("guard_core") and module is not None
        for cls in tuple(vars(module).values())
        if isinstance(cls, type)
    )


def _leaves_a_shadow(target: object | None, attr: str) -> bool:
    if target is None or isinstance(target, (types.ModuleType, type)):
        return False
    held = getattr(target, "__dict__", None)
    return isinstance(held, dict) and attr not in held and hasattr(type(target), attr)


def _is_a_class_method(target: object | None, attr: str) -> bool:
    found = inspect.getattr_static(type(target), attr, None)
    return isinstance(found, (types.FunctionType, staticmethod, classmethod))


def _is_a_data_descriptor(target: object | None, attr: str) -> bool:
    found = inspect.getattr_static(type(target), attr, None)
    return hasattr(type(found), "__set__") or hasattr(type(found), "__delete__")


def _aliases(tree: ast.AST, objects: dict[str, object]) -> dict[str, object]:
    named = dict(objects)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
            and (value := _resolve(node.value, named)) is not None
        ):
            named[node.targets[0].id] = value
    return named


_SETATTR_NAMES = frozenset({"setattr", "replace_member"})


def _is_an_instance(target: object | None) -> bool:
    return target is not None and not isinstance(target, (types.ModuleType, type))


def _assign_site(
    node: ast.Assign, objects: dict[str, object]
) -> tuple[str, str] | None:
    write = node.targets[0]
    if not isinstance(write, ast.Attribute):
        return None
    owner = _resolve(write.value, objects)
    if _leaves_a_shadow(owner, write.attr) and _is_a_class_method(owner, write.attr):
        return ast.unparse(write.value), write.attr
    return None


def _dotted_site(path: str, modules: tuple[str, ...]) -> tuple[str, str] | None:
    if path.split(".")[0] not in modules:
        return None
    target, attr = _resolve_dotted(path)
    refused = (
        _is_a_guard_core_class_function(attr)
        if target is None
        else _leaves_a_shadow(target, attr)
    )
    return (path.rpartition(".")[0], attr) if refused else None


def _setattr_site(
    target_node: ast.expr,
    name_node: ast.expr,
    objects: dict[str, object],
    *,
    undone: bool,
) -> tuple[str, str] | None:
    """``setattr(target, name, v)``: refused for a shared instance when the name is
    not a literal (a save-and-restore loop puts the bound method back) or is a
    method of its class. ``undone`` is a monkeypatch call, whose undo shadows any
    class attribute; a plain ``setattr`` shadows only a method."""
    target = _resolve(target_node, objects)
    if not _is_an_instance(target):
        return None
    if not (isinstance(name_node, ast.Constant) and isinstance(name_node.value, str)):
        return ast.unparse(target_node), ast.unparse(name_node)
    attr = name_node.value
    shadows = _leaves_a_shadow(target, attr)
    if shadows and (undone or _is_a_class_method(target, attr)):
        return ast.unparse(target_node), attr
    return None


def _patch_site(
    node: ast.AST, objects: dict[str, object], modules: tuple[str, ...]
) -> tuple[str, str] | None:
    """The (target text, attribute) of a patch that leaves a shadow, else ``None``."""
    if isinstance(node, ast.Assign):
        return _assign_site(node, objects)
    if not (isinstance(node, ast.Call) and len(node.args) >= 2):
        return None
    first, second = node.args[0], node.args[1]
    func = node.func
    if isinstance(func, ast.Name) and func.id in _SETATTR_NAMES:
        return _setattr_site(first, second, objects, undone=False)
    if not isinstance(func, ast.Attribute):
        return None
    if func.attr == "setattr":
        if isinstance(first, ast.Constant):
            path = first.value
            return _dotted_site(path, modules) if isinstance(path, str) else None
        return _setattr_site(first, second, objects, undone=True)
    if (
        func.attr == "setitem"
        and isinstance(first, ast.Call)
        and ast.unparse(first.func) == "vars"
        and isinstance(second, ast.Constant)
        and _is_a_data_descriptor(_resolve(first.args[0], objects), str(second.value))
    ):
        return ast.unparse(first.args[0]), str(second.value)
    return None


def shadowing_sites(
    source: str, objects: dict[str, object], modules: tuple[str, ...] = ("guard_core",)
) -> list[tuple[int, str, str]]:
    """The patches that leave a shadow on an instance: ``monkeypatch.setattr`` of an
    attribute that lives on the class and not in the instance's ``vars`` (pytest undoes
    it by setting the saved class value on the instance, which shadows a later class
    level patch), in both call forms: the dotted string of a ``modules`` path and the
    object, a name, an attribute chain or an alias of ``objects`` (the names the file
    imported); a plain assignment of such a method; and
    ``monkeypatch.setitem(vars(<name>), ...)`` of a data descriptor, which patches
    nothing. A dotted path that names no object is refused when its last attribute is a
    function of a guard_core class. ``monkeypatch.setitem(vars(<name>), ...)`` of a
    method removes the key again."""
    tree = ast.parse(source)
    found: list[tuple[int, str, str]] = []
    _collect(tree, _aliases(tree, objects), modules, found)
    return found


def _clears_a_singleton(function: ast.AST) -> bool:
    return any(
        isinstance(node, ast.Assign)
        and any(
            isinstance(target, ast.Attribute) and target.attr == "_instance"
            for target in node.targets
        )
        for node in ast.walk(function)
    )


def _rebound_names(function: ast.AST, objects: dict[str, object]) -> set[str]:
    """The names a function takes for its own: a parameter, or a name it assigns a
    value that is not one of ``objects`` (a fresh stand-in, not the shared one). A
    call of a singleton class after the function cleared ``Class._instance`` builds a
    fresh object, so that name is its own too."""
    fresh_calls = _clears_a_singleton(function)
    names = {arg.arg for arg in ast.walk(function) if isinstance(arg, ast.arg)}
    for node in ast.walk(function):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.targets[0], ast.Name)
            and (
                _resolve(node.value, objects) is None
                or (fresh_calls and isinstance(node.value, ast.Call))
            )
        ):
            names.add(node.targets[0].id)
    return names


def _collect(
    node: ast.AST,
    objects: dict[str, object],
    modules: tuple[str, ...],
    found: list[tuple[int, str, str]],
) -> None:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        own = _rebound_names(node, objects)
        objects = {name: obj for name, obj in objects.items() if name not in own}
    if isinstance(node, (ast.Assign, ast.Call)) and (
        site := _patch_site(node, objects, modules)
    ):
        found.append((node.lineno, *site))
    for child in ast.iter_child_nodes(node):
        _collect(child, objects, modules, found)


def _imported(module: types.ModuleType, name: str) -> object | None:
    found: object | None = getattr(module, name, None)
    if found is not None:
        return found
    try:
        return importlib.import_module(f"{module.__name__}.{name}")
    except ModuleNotFoundError:
        return None


def _imported_objects(source: str) -> dict[str, object]:
    objects: dict[str, object] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith(
            "guard_core"
        ):
            module = importlib.import_module(node.module or "")
            for alias in node.names:
                objects[alias.asname or alias.name] = _imported(module, alias.name)
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] != "guard_core":
                    continue
                module = importlib.import_module(alias.name)
                first = alias.name.split(".")[0]
                objects[alias.asname or first] = (
                    module if alias.asname else importlib.import_module(first)
                )
    return objects


_SCANNED_DIRS = ("tests", "specs", "scripts", "tools", "perf_gate", "interop")


def scanned_files() -> list[Path]:
    """Every Python file the tests run or import from this repo: the test files, the
    conftest.py files and helper modules under tests/, and the fixture tools under
    specs/ (and the other script directories)."""
    return sorted(
        path
        for directory in _SCANNED_DIRS
        if (_ROOT / directory).is_dir()
        for path in (_ROOT / directory).rglob("*.py")
        if "__pycache__" not in path.parts
    )


def scan_files(paths: list[Path]) -> list[str]:
    found: list[str] = []
    for path in paths:
        source = path.read_text("utf-8")
        for line, target, attr in shadowing_sites(source, _imported_objects(source)):
            shown = path.relative_to(_ROOT) if path.is_relative_to(_ROOT) else path
            found.append(f"{shown}:{line} {target}.{attr}")
    return found


def scan_tests_tree() -> list[str]:
    return scan_files(scanned_files())


def shared_instance_classes() -> list[str]:
    """The guard_core classes whose no-argument call answers a module-level shared
    instance, found by calling them."""
    return sorted(
        f"{cls.__module__}.{cls.__name__}"
        for module_name, module in tuple(sys.modules.items())
        if module_name.startswith("guard_core") and module is not None
        for cls in tuple(vars(module).values())
        if isinstance(cls, type)
        and cls.__module__ == module_name
        and _shared_instance_of(cls) is not None
    )


class _Shared:
    attribute = 1
    own_state: int

    def __init__(self) -> None:
        self.own_state = 0

    def method(self) -> int:
        return 1

    @property
    def readonly(self) -> int:
        return 1


_SHARED = _Shared()
_MODULES = (__name__.split(".")[0],)
_PLANTED = {
    "a method": 'monkeypatch.setattr(shared, "method", lambda: 2)',
    "a constant": 'monkeypatch.setattr(shared, "attribute", 2)',
    "a dotted string": f'monkeypatch.setattr("{__name__}._SHARED.method", lambda: 2)',
    "a dotted string no object answers": (
        f'monkeypatch.setattr("{__name__}._ABSENT._ban_ip_escalating", lambda: 2)'
    ),
    "an attribute chain": 'monkeypatch.setattr(holder.shared, "method", lambda: 2)',
    "an alias": 'alias = shared\nmonkeypatch.setattr(alias, "method", lambda: 2)',
    "a plain assignment": "shared.method = lambda: 2",
    "a data descriptor through the instance dict": (
        'monkeypatch.setitem(vars(shared), "readonly", 2)'
    ),
}
_ALLOWED = {
    "the class": 'monkeypatch.setattr(_Shared, "method", lambda self: 2)',
    "the instance dict": 'monkeypatch.setitem(vars(shared), "method", lambda: 2)',
    "an attribute the instance holds": 'monkeypatch.setattr(shared, "own_state", 3)',
    "an attribute the class lacks": (
        'monkeypatch.setattr(shared, "new", 3, raising=False)'
    ),
    "a module": 'monkeypatch.setattr(types, "method", 3, raising=False)',
    "a dotted string of the class": (
        f'monkeypatch.setattr("{__name__}._Shared.method", lambda self: 2)'
    ),
    "a plain assignment of a constant": "shared.attribute = 3",
    "a stand-in of the same name": (
        "def test() -> None:\n"
        "    shared = Stand()\n"
        '    monkeypatch.setattr(shared, "method", lambda: 2)\n'
        "    shared.method = lambda: 3"
    ),
    "a parameter of the same name": (
        "def test(shared: object) -> None:\n"
        '    monkeypatch.setattr(shared, "method", lambda: 2)'
    ),
}


def _objects() -> dict[str, object]:
    return {
        "shared": _SHARED,
        "holder": types.SimpleNamespace(shared=_SHARED),
        "_Shared": _Shared,
        "types": types,
    }


@pytest.mark.parametrize("kind", list(_PLANTED))
def test_the_scan_refuses_an_instance_patch_that_leaves_a_shadow(kind: str) -> None:
    assert shadowing_sites(_PLANTED[kind], _objects(), _MODULES)


@pytest.mark.parametrize("kind", list(_ALLOWED))
def test_the_scan_allows_the_class_the_instance_dict_and_own_state(kind: str) -> None:
    assert shadowing_sites(_ALLOWED[kind], _objects(), _MODULES) == []


_IMPORT_SHAPES = """\
import guard_core.handlers.ipban_handler as ipban_c
from guard_core.sync.handlers import ipban_handler as ipban_b
from guard_core.sync.handlers.ipban_handler import ip_ban_manager


def test_a(monkeypatch):
    monkeypatch.setattr(ip_ban_manager, "is_ip_banned", None)


def test_b(monkeypatch):
    monkeypatch.setattr(ipban_b.ip_ban_manager, "is_ip_banned", None)


def test_c(monkeypatch):
    monkeypatch.setattr(ipban_c.ip_ban_manager, "is_ip_banned", None)


def test_d(monkeypatch):
    mgr = ipban_c.ip_ban_manager
    monkeypatch.setattr(mgr, "is_ip_banned", None)


def test_e(monkeypatch):
    mgr = ip_ban_manager
    monkeypatch.setattr(mgr, "is_ip_banned", None)


def test_f(monkeypatch):
    monkeypatch.setattr(
        "guard_core.sync.handlers.ipban_handler.ip_ban_manager.is_ip_banned", None
    )


def test_g(monkeypatch):
    monkeypatch.setattr(ip_ban_manager, "_ban_ip_escalating", None)


def test_h(monkeypatch):
    import guard_core.handlers.ipban_handler
    manager = guard_core.handlers.ipban_handler.ip_ban_manager
    monkeypatch.setattr(manager, "is_ip_banned", None)
"""


def test_the_scan_resolves_every_import_form_of_the_shared_object() -> None:
    lines = _IMPORT_SHAPES.splitlines()
    expected = [n for n, text in enumerate(lines, 1) if "setattr(" in text]

    found = shadowing_sites(_IMPORT_SHAPES, _imported_objects(_IMPORT_SHAPES))

    assert [line for line, _, _ in found] == expected
    assert len(expected) == 8


_HARNESS_SWAP = """\
from guard_core.sync.handlers.cloud_handler import cloud_handler


def run():
    saved = {
        attr: getattr(cloud_handler, attr, None)
        for attr in ("agent_handler", "is_cloud_ip")
    }
    try:
        pass
    finally:
        for attr, value in saved.items():
            setattr(cloud_handler, attr, value)
"""
_SAVE_AND_RESTORE = {
    "a restore loop with a variable name": _HARNESS_SWAP,
    "a literal name restored by setattr": (
        "from guard_core.sync.handlers.cloud_handler import cloud_handler\n"
        'saved = getattr(cloud_handler, "is_cloud_ip")\n'
        'setattr(cloud_handler, "is_cloud_ip", saved)\n'
    ),
    "a literal name swapped by replace_member": (
        "from guard_core.sync.handlers.cloud_handler import cloud_handler\n"
        'replace_member(cloud_handler, "is_cloud_ip", None)\n'
    ),
    "monkeypatch.setattr with a variable name": (
        "from guard_core.sync.handlers.cloud_handler import cloud_handler\n"
        "def test(monkeypatch, name):\n"
        "    monkeypatch.setattr(cloud_handler, name, None)\n"
    ),
}
_SINGLETON_CALLS = {
    "an alias of the call": (
        "from guard_core.sync.handlers.security_headers_handler import "
        "SecurityHeadersManager\n"
        "def test(monkeypatch):\n"
        "    manager = SecurityHeadersManager()\n"
        '    monkeypatch.setattr(manager, "cors_params_for", None)\n'
    ),
    "the call itself": (
        "from guard_core.sync.handlers.suspatterns_handler import SusPatternsManager\n"
        "def test(monkeypatch):\n"
        '    monkeypatch.setattr(SusPatternsManager(), "initialize_agent", None)\n'
    ),
}
_SWAPS_THAT_LEAVE_NOTHING = {
    "the instance dict and a pop": (
        "from guard_core.sync.handlers.cloud_handler import cloud_handler\n"
        'vars(cloud_handler)["is_cloud_ip"] = None\n'
        'vars(cloud_handler).pop("is_cloud_ip", None)\n'
    ),
    "a data attribute": (
        "from guard_core.sync.handlers.cloud_handler import cloud_handler\n"
        'setattr(cloud_handler, "agent_handler", None)\n'
    ),
    "a singleton class cleared first": (
        "from guard_core.sync.handlers.ipban_handler import IPBanManager\n"
        "def test(monkeypatch):\n"
        "    IPBanManager._instance = None\n"
        "    manager = IPBanManager()\n"
        '    monkeypatch.setattr(manager, "_ban_ip_escalating", None)\n'
    ),
}


@pytest.mark.parametrize(
    "source",
    [*_SAVE_AND_RESTORE.values(), *_SINGLETON_CALLS.values()],
    ids=[*_SAVE_AND_RESTORE, *_SINGLETON_CALLS],
)
def test_the_scan_refuses_the_shapes_the_first_scan_missed(source: str) -> None:
    assert shadowing_sites(source, _imported_objects(source))


@pytest.mark.parametrize(
    "source",
    list(_SWAPS_THAT_LEAVE_NOTHING.values()),
    ids=list(_SWAPS_THAT_LEAVE_NOTHING),
)
def test_the_scan_allows_a_swap_that_puts_nothing_on_the_shared_instance(
    source: str,
) -> None:
    assert shadowing_sites(source, _imported_objects(source)) == []


def test_the_scan_reads_files_outside_the_test_modules(tmp_path: Path) -> None:
    helper = tmp_path / "harness_like.py"
    helper.write_text(_HARNESS_SWAP)

    names = {path.relative_to(_ROOT).as_posix() for path in scanned_files()}

    assert {
        "tests/conftest.py",
        "tests/singleton_shadow_guard.py",
        "specs/fixtures/tools/events_harness.py",
    } <= names
    assert [site.split(" ")[1] for site in scan_files([helper])] == [
        "cloud_handler.attr"
    ]


def test_every_class_that_returns_a_shared_instance_is_found_by_calling_it() -> None:
    for module in (
        "cloud_handler",
        "ipban_handler",
        "security_headers_handler",
        "suspatterns_handler",
    ):
        importlib.import_module(f"guard_core.sync.handlers.{module}")
        importlib.import_module(f"guard_core.sync.handlers.{module}")

    assert [
        name for name in shared_instance_classes() if name.startswith("guard_core.")
    ] == [
        f"guard_core.{tree}handlers.{module}.{cls}"
        for tree in ("", "sync.")
        for module, cls in (
            ("cloud_handler", "CloudManager"),
            ("ipban_handler", "IPBanManager"),
            ("security_headers_handler", "SecurityHeadersManager"),
            ("suspatterns_handler", "SusPatternsManager"),
        )
    ]


def test_no_test_patches_a_class_attribute_on_a_shared_instance() -> None:
    code = (
        "import json; from tests.test_no_shared_instance_shadow import scan_tests_tree;"
        " print(json.dumps(scan_tests_tree()))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout.splitlines()[-1]) == []
