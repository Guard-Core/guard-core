import ast
from pathlib import Path

import pytest

TESTS = next(p for p in Path(__file__).resolve().parents if p.name == "tests")
HELPERS = {TESTS / "bounded_threads.py", TESTS / "test_sync" / "bounded_threads.py"}


def _is_switch_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    return (isinstance(func, ast.Attribute) and func.attr == "setswitchinterval") or (
        isinstance(func, ast.Name) and func.id == "setswitchinterval"
    )


def _barrier_action_names(tree: ast.AST) -> set[str]:
    actions: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
        if name != "Barrier":
            continue
        candidates = node.args[1:2] + [
            k.value for k in node.keywords if k.arg == "action"
        ]
        actions.update(c.id for c in candidates if isinstance(c, ast.Name))
    return actions


def _unparked_interval_changes(source: str) -> list[int]:
    """Lines that set a constant switch interval outside a barrier action.

    A constant interval is set only by the action of a threading.Barrier, which
    runs once every worker is past thread start-up and parked on it. Restoring a
    saved value (a non-constant argument) is allowed anywhere.
    """
    tree = ast.parse(source)
    actions = _barrier_action_names(tree)
    lines: list[int] = []

    def visit(node: ast.AST, in_action: bool) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            in_action = in_action or node.name in actions
        if _is_switch_call(node):
            assert isinstance(node, ast.Call)
            constant = bool(node.args) and isinstance(node.args[0], ast.Constant)
            if constant and not in_action:
                lines.append(node.lineno)
        for child in ast.iter_child_nodes(node):
            visit(child, in_action)

    visit(tree, False)
    return lines


def test_no_test_sets_the_switch_interval_before_its_threads_are_parked() -> None:
    files = sorted(p for p in TESTS.rglob("*.py") if p not in HELPERS)
    assert len(files) > 100
    offenders = {
        str(path.relative_to(TESTS)): lines
        for path in files
        if (lines := _unparked_interval_changes(path.read_text()))
    }
    assert offenders == {}, (
        "a tiny sys.setswitchinterval before the workers are parked dies at "
        "thread start-up under the coverage tracer on Python 3.10; set it in the "
        "action of the start Barrier (FastSwitchGate in tests/bounded_threads.py): "
        f"{offenders}"
    )


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("import sys\nsys.setswitchinterval(1e-6)\n", [2]),
        (
            "import sys\ndef fixture():\n    sys.setswitchinterval(1e-6)\n    yield\n",
            [3],
        ),
        ("import sys\nprevious = 1.0\nsys.setswitchinterval(previous)\n", []),
        (
            "import sys, threading\n"
            "def fast():\n"
            "    sys.setswitchinterval(1e-6)\n"
            "b = threading.Barrier(2, fast)\n",
            [],
        ),
        (
            "import sys, threading\n"
            "def fast():\n"
            "    sys.setswitchinterval(1e-6)\n"
            "b = threading.Barrier(2, action=fast)\n",
            [],
        ),
        (
            "import sys, threading\n"
            "def fast():\n"
            "    sys.setswitchinterval(1e-6)\n"
            "b = threading.Barrier(2)\n",
            [3],
        ),
    ],
)
def test_the_scan_flags_an_interval_set_outside_a_barrier_action(
    source: str, expected: list[int]
) -> None:
    assert _unparked_interval_changes(source) == expected
