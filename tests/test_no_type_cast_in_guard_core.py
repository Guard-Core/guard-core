import ast
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE = _ROOT / "guard_core"

# The one production cast left: _multipart_text_parts walks message.get_payload(), whose
# stub is a union. Named here for its own follow-up; every other module takes none.
_STILL_CASTING = frozenset({"_utils/body_form_scan.py"})


def _cast_sites(source: str) -> list[int]:
    lines = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == "cast" for alias in node.names
        ):
            lines.append(node.lineno)
        elif isinstance(node, ast.Call):
            func = node.func
            if (isinstance(func, ast.Name) and func.id == "cast") or (
                isinstance(func, ast.Attribute) and func.attr == "cast"
            ):
                lines.append(node.lineno)
    return lines


def _module_key(path: Path) -> str:
    relative = path.relative_to(_PACKAGE)
    parts = relative.parts[1:] if relative.parts[0] == "sync" else relative.parts
    return "/".join(parts)


def test_no_guard_core_module_casts_a_type() -> None:
    offenders = [
        f"{path.relative_to(_ROOT)}:{line}"
        for path in sorted(_PACKAGE.rglob("*.py"))
        if _module_key(path) not in _STILL_CASTING
        for line in _cast_sites(path.read_text())
    ]

    assert not offenders, (
        "typing.cast hides a type error from the checker; type the value instead "
        f"(overloads, a typed boundary): {offenders}"
    )


def test_the_named_exception_is_in_both_trees_and_still_casts() -> None:
    for name in _STILL_CASTING:
        for path in (_PACKAGE / name, _PACKAGE / "sync" / name):
            assert _cast_sites(path.read_text()), f"{path} no longer casts: drop it"


def test_the_scan_sees_each_way_to_cast() -> None:
    planted = (
        "import typing\n"
        "from typing import cast\n"
        "a = cast('int', 1)\n"
        "b = typing.cast('int', 1)\n"
    )

    assert _cast_sites(planted) == [2, 3, 4]
