import ast
from pathlib import Path

import pytest

TESTS = next(p for p in Path(__file__).resolve().parents if p.name == "tests")
HELPERS = {TESTS / "bounded_threads.py", TESTS / "test_sync" / "bounded_threads.py"}


_DEFAULT_INTERVAL = 0.005
_FOLDS = {
    ast.Add: lambda x, y: x + y,
    ast.Sub: lambda x, y: x - y,
    ast.Mult: lambda x, y: x * y,
    ast.Div: lambda x, y: x / y,
    ast.Pow: lambda x, y: x**y,
}
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)


def _folded(node: ast.AST | None, values: dict[str, float]) -> float | None:
    """The number that constants, names bound once to a number, signs and arithmetic
    stand for; None for anything else (a call, a parameter, an attribute)."""
    if isinstance(node, ast.Constant):
        value = node.value
        if isinstance(value, bool) or not isinstance(value, int | float):
            return None
        return float(value)
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub | ast.UAdd):
        operand = _folded(node.operand, values)
        negate = isinstance(node.op, ast.USub)
        return operand if operand is None or not negate else -operand
    if isinstance(node, ast.BinOp) and type(node.op) in _FOLDS:
        left, right = _folded(node.left, values), _folded(node.right, values)
        divides_by_zero = isinstance(node.op, ast.Div) and right == 0
        if left is None or right is None or divides_by_zero:
            return None
        return float(_FOLDS[type(node.op)](left, right))
    return None


def _numbers_bound_once(tree: ast.AST) -> dict[str, float]:
    bindings: dict[str, list[ast.AST | None]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bindings.setdefault(target.id, []).append(node.value)
        elif isinstance(node, ast.AugAssign | ast.AnnAssign):
            if isinstance(node.target, ast.Name):
                bindings.setdefault(node.target.id, []).append(None)
    values: dict[str, float] = {}
    for _ in range(3):
        for name, bound in bindings.items():
            if len(bound) == 1 and (number := _folded(bound[0], values)) is not None:
                values[name] = number
    return values


def _is_the_setter(node: ast.AST, aliases: set[str]) -> bool:
    """``sys.setswitchinterval``, a name bound to it, or ``getattr`` of it."""
    if isinstance(node, ast.Attribute):
        return node.attr == "setswitchinterval"
    if isinstance(node, ast.Name):
        return node.id == "setswitchinterval" or node.id in aliases
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "getattr"
        and len(node.args) == 2
        and isinstance(node.args[1], ast.Constant)
        and node.args[1].value == "setswitchinterval"
    )


def _setter_aliases(tree: ast.AST) -> set[str]:
    aliases: set[str] = set()
    for _ in range(2):
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and _is_the_setter(node.value, aliases):
                aliases.update(t.id for t in node.targets if isinstance(t, ast.Name))
            elif isinstance(node, ast.ImportFrom) and node.module == "sys":
                aliases.update(
                    a.asname
                    for a in node.names
                    if a.name == "setswitchinterval" and a.asname
                )
    return aliases


def _called_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _enclosing(
    node: ast.AST, parents: dict[int, ast.AST], kinds: tuple[type, ...]
) -> ast.AST | None:
    while id(node) in parents:
        node = parents[id(node)]
        if isinstance(node, kinds):
            return node
    return None


def _barrier_actions(tree: ast.AST, parents: dict[int, ast.AST]) -> set[int]:
    """The functions and lambdas (by id) a threading.Barrier runs as its action: a
    name's function outside every class, a method named through ``self`` or ``cls``
    in the class that builds the barrier, or the lambda itself."""
    actions: set[int] = set()
    defs = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
        if _called_name(call) != "Barrier":
            continue
        owner = _enclosing(call, parents, (ast.ClassDef,))
        for action in call.args[1:2] + [
            k.value for k in call.keywords if k.arg == "action"
        ]:
            if isinstance(action, ast.Lambda):
                actions.add(id(action))
            elif isinstance(action, ast.Name):
                actions.update(
                    id(d)
                    for d in defs
                    if d.name == action.id
                    and not isinstance(parents[id(d)], ast.ClassDef)
                )
            elif isinstance(action, ast.Attribute) and isinstance(
                action.value, ast.Name
            ):
                if action.value.id in ("self", "cls"):
                    actions.update(
                        id(d)
                        for d in defs
                        if d.name == action.attr and parents[id(d)] is owner
                    )
    return actions


def _unparked_interval_changes(source: str) -> list[int]:
    """Lines that set a tiny switch interval outside a barrier action.

    A tiny interval is set only by the action of a threading.Barrier, which runs
    once every worker is past thread start-up and parked on it. A value is tiny
    when it folds to a number not above the interpreter's default of 0.005 s (a
    literal, a signed or computed one, a name bound once to one); an argument that
    does not fold (a saved ``getswitchinterval()``) restores and is allowed anywhere.
    A call to a function that sets one counts the same, so does every spelling of
    the setter (an alias, ``from sys import setswitchinterval as ssi``, ``getattr``).
    """
    if "setswitchinterval" not in source:
        return []
    tree = ast.parse(source)
    parents = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
    numbers, aliases = _numbers_bound_once(tree), _setter_aliases(tree)
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)]
    sets_one = [
        c
        for c in calls
        if _is_the_setter(c.func, aliases)
        and (value := _folded(c.args[0] if c.args else None, numbers)) is not None
        and value <= _DEFAULT_INTERVAL
    ]
    setters = {
        f.name
        for c in sets_one
        if isinstance(
            f := _enclosing(c, parents, _FUNCTIONS),
            ast.FunctionDef | ast.AsyncFunctionDef,
        )
    }
    changes = sets_one + [c for c in calls if _called_name(c) in setters]
    actions = _barrier_actions(tree, parents)
    return sorted(
        {
            c.lineno
            for c in changes
            if id(_enclosing(c, parents, _FUNCTIONS + (ast.ClassDef,))) not in actions
        }
    )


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
        ("import sys\nINTERVAL = 1e-6\nsys.setswitchinterval(INTERVAL)\n", [3]),
        ("import sys\nsys.setswitchinterval(-1e-6)\n", [2]),
        ("import sys\nsys.setswitchinterval(1e-3 / 1000)\n", [2]),
        ("import sys\nA = 1e-3\nB = A / 1000\nsys.setswitchinterval(B)\n", [4]),
        ("import sys\nsys.setswitchinterval(0.05)\n", []),
        ("import sys\nsys.setswitchinterval(sys.getswitchinterval())\n", []),
        ("import sys\nssi = sys.setswitchinterval\nssi(1e-6)\n", [3]),
        ("from sys import setswitchinterval as ssi\nssi(1e-6)\n", [2]),
        ("import sys\ngetattr(sys, 'setswitchinterval')(1e-6)\n", [2]),
        ("import sys\nswitch = getattr(sys, 'setswitchinterval')\nswitch(1e-6)\n", [3]),
        (
            "import sys, threading\n"
            "def fast():\n"
            "    sys.setswitchinterval(1e-6)\n"
            "fast()\n"
            "b = threading.Barrier(2, fast)\n",
            [4],
        ),
        (
            "import sys, threading\n"
            "def fast():\n"
            "    def inner():\n"
            "        sys.setswitchinterval(1e-6)\n"
            "    inner()\n"
            "b = threading.Barrier(2, fast)\n",
            [4],
        ),
        (
            "import sys, threading\n"
            "class Other:\n"
            "    def fast(self):\n"
            "        sys.setswitchinterval(1e-6)\n"
            "def fast():\n"
            "    pass\n"
            "b = threading.Barrier(2, fast)\n",
            [4],
        ),
        (
            "import sys, threading\n"
            "class Gate:\n"
            "    def __init__(self):\n"
            "        self.b = threading.Barrier(2, self.fast)\n"
            "    def fast(self):\n"
            "        sys.setswitchinterval(1e-6)\n",
            [],
        ),
        (
            "import sys, threading\n"
            "b = threading.Barrier(2, lambda: sys.setswitchinterval(1e-6))\n",
            [],
        ),
        (
            "import sys, threading\n"
            "b = threading.Barrier(2, action=lambda: sys.setswitchinterval(1e-6))\n"
            "sys.setswitchinterval(1e-6)\n",
            [3],
        ),
    ],
)
def test_the_scan_flags_an_interval_set_outside_a_barrier_action(
    source: str, expected: list[int]
) -> None:
    assert _unparked_interval_changes(source) == expected
