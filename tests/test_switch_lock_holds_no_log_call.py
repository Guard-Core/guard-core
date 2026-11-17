import ast
from pathlib import Path

import pytest

_GUARD_CORE = Path(__file__).resolve().parent.parent / "guard_core"
_TREES = {
    "async": ("handlers/_cloud_switched_read.py", "handlers/cloud_handler.py"),
    "sync": (
        "sync/handlers/_cloud_switched_read.py",
        "sync/handlers/cloud_handler.py",
    ),
}
_LOG_METHODS = {"debug", "info", "warning", "error", "exception", "critical", "log"}


def _functions(
    files: tuple[str, ...],
) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    found: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
    for name in files:
        for node in ast.walk(ast.parse((_GUARD_CORE / name).read_text())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found[node.name] = node
    return found


def _log_call_name(call: ast.Call) -> str | None:
    function = call.func
    if (
        isinstance(function, ast.Attribute)
        and function.attr in _LOG_METHODS
        and isinstance(function.value, ast.Attribute)
        and function.value.attr == "logger"
    ):
        return f"logger.{function.attr}"
    return None


def _self_method_called(call: ast.Call) -> str | None:
    function = call.func
    if (
        isinstance(function, ast.Attribute)
        and isinstance(function.value, ast.Name)
        and function.value.id == "self"
    ):
        return function.attr
    return None


def _reaches_a_log_call(
    node: ast.AST,
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef],
    seen: frozenset[str] = frozenset(),
) -> str | None:
    awaited = {
        id(n.value)
        for n in ast.walk(node)
        if isinstance(n, ast.Await) and isinstance(n.value, ast.Call)
    }
    for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
        logged = _log_call_name(call)
        if logged is not None:
            return logged
        called = _self_method_called(call)
        if called in functions and called not in seen:
            runs_now = id(call) in awaited or not isinstance(
                functions[called], ast.AsyncFunctionDef
            )
            if not runs_now:
                continue
            inner = _reaches_a_log_call(functions[called], functions, seen | {called})
            if inner is not None:
                return f"{called} -> {inner}"
    return None


def _holds_the_switch_lock(node: ast.With) -> bool:
    return any(
        isinstance(item.context_expr, ast.Attribute)
        and item.context_expr.attr == "_switch_lock"
        for item in node.items
    )


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_no_log_call_is_reachable_while_the_switch_lock_is_held(tree: str) -> None:
    files = _TREES[tree]
    functions = _functions(files)
    offenders = []
    for name in files:
        for node in ast.walk(ast.parse((_GUARD_CORE / name).read_text())):
            if not isinstance(node, ast.With) or not _holds_the_switch_lock(node):
                continue
            reached = _reaches_a_log_call(node, functions)
            if reached is not None:
                offenders.append(f"{name}:{node.lineno} {reached}")

    assert not offenders, (
        "a logger call runs while _switch_lock is held, so a handler that calls "
        "back into the manager deadlocks: " + "; ".join(offenders)
    )
