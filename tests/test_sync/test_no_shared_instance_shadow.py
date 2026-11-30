import ast
import importlib
import json
import subprocess
import sys
import types
from pathlib import Path

import pytest

_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent


def shadowing_sites(
    source: str, objects: dict[str, object]
) -> list[tuple[int, str, str]]:
    """The ``monkeypatch.setattr(<name>, "<attr>", ...)`` calls whose target is an
    instance from ``objects`` (the names the file imported) and whose attribute lives
    on the class and not in the instance's ``vars``: pytest undoes such a patch by
    setting the saved class value on the instance, which shadows a later class level
    patch. ``monkeypatch.setitem(vars(<name>), ...)`` removes the key again."""
    found: list[tuple[int, str, str]] = []
    for node in ast.walk(ast.parse(source)):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "setattr"
            and len(node.args) >= 2
            and isinstance(node.args[0], ast.Name)
            and isinstance(node.args[1], ast.Constant)
            and isinstance(node.args[1].value, str)
        ):
            continue
        target, attr = node.args[0].id, node.args[1].value
        instance = objects.get(target)
        if instance is None or isinstance(instance, (types.ModuleType, type)):
            continue
        if attr not in vars(instance) and hasattr(type(instance), attr):
            found.append((node.lineno, target, attr))
    return found


def _imported_objects(source: str) -> dict[str, object]:
    objects: dict[str, object] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith(
            "guard_core"
        ):
            module = importlib.import_module(node.module or "")
            for alias in node.names:
                objects[alias.asname or alias.name] = getattr(module, alias.name, None)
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


_PLANTED = {
    "a method": 'monkeypatch.setattr(shared, "method", lambda: 2)',
    "a constant": 'monkeypatch.setattr(shared, "attribute", 2)',
}
_ALLOWED = {
    "the class": 'monkeypatch.setattr(_Shared, "method", lambda self: 2)',
    "the instance dict": 'monkeypatch.setitem(vars(shared), "method", lambda: 2)',
    "an attribute the instance holds": 'monkeypatch.setattr(shared, "own_state", 3)',
    "an attribute the class lacks": (
        'monkeypatch.setattr(shared, "new", 3, raising=False)'
    ),
    "a module": 'monkeypatch.setattr(types, "method", 3, raising=False)',
}


@pytest.mark.parametrize("kind", list(_PLANTED))
def test_the_scan_refuses_an_instance_patch_of_a_class_attribute(kind: str) -> None:
    objects: dict[str, object] = {"shared": _Shared()}

    assert shadowing_sites(_PLANTED[kind], objects)


@pytest.mark.parametrize("kind", list(_ALLOWED))
def test_the_scan_allows_the_class_the_instance_dict_and_own_state(kind: str) -> None:
    objects: dict[str, object] = {
        "shared": _Shared(),
        "_Shared": _Shared,
        "types": types,
    }

    assert shadowing_sites(_ALLOWED[kind], objects) == []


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
