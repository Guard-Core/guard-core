import ast
import importlib
import inspect
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent


def _resolve(node: ast.expr, objects: dict[str, object]) -> object | None:
    if isinstance(node, ast.Name):
        return objects.get(node.id)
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


def _patch_site(
    node: ast.AST, objects: dict[str, object], modules: tuple[str, ...]
) -> tuple[str, str] | None:
    """The (target text, attribute) of a patch that leaves a shadow, else ``None``."""
    if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Attribute):
        write = node.targets[0]
        owner = _resolve(write.value, objects)
        if _leaves_a_shadow(owner, write.attr) and _is_a_class_method(
            owner, write.attr
        ):
            return ast.unparse(write.value), write.attr
        return None
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and len(node.args) >= 2
    ):
        return None
    first, second = node.args[0], node.args[1]
    if node.func.attr == "setattr" and isinstance(first, ast.Constant):
        path = first.value
        if not (isinstance(path, str) and path.split(".")[0] in modules):
            return None
        target, attr = _resolve_dotted(path)
        refused = (
            _is_a_guard_core_class_function(attr)
            if target is None
            else _leaves_a_shadow(target, attr)
        )
        return (path.rpartition(".")[0], attr) if refused else None
    if not (isinstance(second, ast.Constant) and isinstance(second.value, str)):
        return None
    attr = second.value
    if node.func.attr == "setattr":
        return (
            (ast.unparse(first), attr)
            if _leaves_a_shadow(_resolve(first, objects), attr)
            else None
        )
    if (
        node.func.attr == "setitem"
        and isinstance(first, ast.Call)
        and ast.unparse(first.func) == "vars"
        and _is_a_data_descriptor(_resolve(first.args[0], objects), attr)
    ):
        return ast.unparse(first.args[0]), attr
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


def _rebound_names(function: ast.AST, objects: dict[str, object]) -> set[str]:
    """The names a function takes for its own: a parameter, or a name it assigns a
    value that is not one of ``objects`` (a fresh stand-in, not the shared one)."""
    names = {arg.arg for arg in ast.walk(function) if isinstance(arg, ast.arg)}
    for node in ast.walk(function):
        if (
            isinstance(node, ast.Assign)
            and isinstance(node.targets[0], ast.Name)
            and _resolve(node.value, objects) is None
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


def scan_tests_tree() -> list[str]:
    found: list[str] = []
    for path in sorted(_TESTS.rglob("test_*.py")):
        source = path.read_text("utf-8")
        for line, target, attr in shadowing_sites(source, _imported_objects(source)):
            found.append(f"{path.relative_to(_ROOT)}:{line} {target}.{attr}")
    return found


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
