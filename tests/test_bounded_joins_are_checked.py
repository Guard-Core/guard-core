import ast
import re
from pathlib import Path
from typing import Any

import pytest

TESTS = next(p for p in Path(__file__).resolve().parents if p.name == "tests")
HELPERS = {TESTS / "bounded_threads.py", TESTS / "test_sync" / "bounded_threads.py"}
_TIMEOUT_NAME = re.compile(r"timeout|second|bound|deadline|wall", re.IGNORECASE)

# Joins that are best effort by design, as "tests-relative path:line": each is a
# teardown that must not fail the test it cleans up after (reason beside it).
_TEARDOWN = (
    "teardown of a daemon server thread blocked on a socket; the listener is "
    "closed next, and a raise here would hide the failure of the test it follows"
)
_HEAD = (
    "a 0.3 s head start for a thread the test then polls for (up to 1 s); the "
    "thread may legitimately outlast it"
)
_SECOND = (
    "the second join, after a blocked writer is released, only avoids leaking "
    "the thread; the verdict is the first join's `finished`"
)
BEST_EFFORT: dict[str, str] = {
    "geo_fixture.py:64": _TEARDOWN,
    "test_sync/geo_fixture.py:64": _TEARDOWN,
    "redis_outage_standins.py:89": _TEARDOWN,
    "redis_outage_standins.py:119": _TEARDOWN,
    "test_core/test_cloud_followers_are_told_of_a_move.py:227": _HEAD,
    "test_sync/test_core/test_cloud_followers_are_told_of_a_move.py:231": _HEAD,
    "test_sus_patterns/test_redos_limited_child_pipe_room.py:62": _SECOND,
    "test_sync/test_sus_patterns/test_redos_limited_child_pipe_room.py:62": _SECOND,
}


def _function_scopes(tree: ast.AST) -> list[ast.AST]:
    return [tree] + [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _own_nodes(scope: ast.AST) -> list[Any]:
    """The nodes of a scope without those of the functions nested inside it."""
    found: list[Any] = []
    pending = list(ast.iter_child_nodes(scope))
    while pending:
        node = pending.pop()
        found.append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            pending.extend(ast.iter_child_nodes(node))
    return found


def _bounded_join_receiver(node: ast.AST) -> ast.expr | None:
    """A ``thread.join(timeout=...)`` or ``process.join(<seconds>)``: a join that
    can return with the thread or process still running; returns what is joined.
    ``str.join`` has a string receiver or a collection argument, a bare ``join()``
    never returns early."""
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "join"
        and not isinstance(node.func.value, (ast.Constant, ast.JoinedStr))
    ):
        return None
    receiver = node.func.value
    if any(k.arg == "timeout" for k in node.keywords):
        return receiver
    if len(node.args) != 1 or node.keywords:
        return None
    arg = node.args[0]
    if isinstance(arg, ast.Constant):
        return receiver if isinstance(arg.value, (int, float)) else None
    name = arg.id if isinstance(arg, ast.Name) else getattr(arg, "attr", "")
    return receiver if _TIMEOUT_NAME.search(name) else None


def _loop_collection(join: ast.AST, receiver: ast.expr, scope: ast.AST) -> str | None:
    """The unparsed iterable of the ``for`` loop whose variable is joined."""
    for node in _own_nodes(scope):
        if (
            isinstance(node, ast.For)
            and isinstance(node.target, ast.Name)
            and isinstance(receiver, ast.Name)
            and node.target.id == receiver.id
            and any(join is inner for inner in ast.walk(node))
        ):
            return ast.unparse(node.iter)
    return None


def _collection_members(iterable: ast.AST) -> list[ast.AST]:
    """``threads`` is one collection; ``(disturber, *checkers)`` is three."""
    if not isinstance(iterable, (ast.Tuple, ast.List)):
        return [iterable]
    return [e.value if isinstance(e, ast.Starred) else e for e in iterable.elts]


def _ended_receiver(node: ast.AST) -> ast.expr | None:
    """What an ``is_alive()`` call, an ``exitcode`` read or an
    ``assert_task_finished(...)`` call asks about."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "is_alive"
    ):
        return node.func.value
    if isinstance(node, ast.Attribute) and node.attr == "exitcode":
        return node.value
    if (
        isinstance(node, ast.Call)
        and getattr(node.func, "id", "") == "assert_task_finished"
        and node.args
    ):
        return node.args[0]
    return None


def _ended_checks(scope: ast.AST) -> list[tuple[int, str]]:
    """(line, what) of every ended-check in the scope. A check on the variable of a
    comprehension is recorded as ``for:<collection>`` (each member of a literal
    collection), never as the variable, which is only a name inside it."""
    nodes = _own_nodes(scope)
    over: dict[int, list[str]] = {}
    for node in nodes:
        if not isinstance(node, (ast.ListComp, ast.GeneratorExp, ast.SetComp)):
            continue
        for generator in node.generators:
            if not isinstance(generator.target, ast.Name):
                continue
            members = [
                "for:" + ast.unparse(m) for m in _collection_members(generator.iter)
            ]
            for inner in ast.walk(node):
                receiver = _ended_receiver(inner)
                if (
                    isinstance(receiver, ast.Name)
                    and receiver.id == generator.target.id
                ):
                    over[id(inner)] = members
    checks: list[tuple[int, str]] = []
    for node in nodes:
        receiver = _ended_receiver(node)
        if receiver is None:
            continue
        for who in over.get(id(node), [ast.unparse(receiver)]):
            checks.append((node.lineno, who))
    return checks


def _unchecked_bounded_joins(source: str) -> list[int]:
    """Lines of a bounded join with no ended-check after it in the same function.

    The check names the joined thread or process (``is_alive()``, ``exitcode``,
    ``assert_task_finished``); a loop join over a collection is checked by one
    over the same collection.
    """
    tree = ast.parse(source)
    lines: list[int] = []
    for scope in _function_scopes(tree):
        checks = _ended_checks(scope)
        for node in _own_nodes(scope):
            joined = _bounded_join_receiver(node)
            if joined is None:
                continue
            receiver = ast.unparse(joined)
            collection = _loop_collection(node, joined, scope)
            wanted = {receiver, "for:" + receiver} | (
                {"for:" + collection} if collection else set()
            )
            if not any(line >= node.lineno and who in wanted for line, who in checks):
                lines.append(node.lineno)
    return sorted(lines)


def _offenders() -> tuple[set[str], int]:
    files = sorted(p for p in TESTS.rglob("*.py") if p not in HELPERS)
    found = {
        f"{path.relative_to(TESTS)}:{line}"
        for path in files
        if "__pycache__" not in path.parts
        for line in _unchecked_bounded_joins(path.read_text())
    }
    return found, len(files)


def test_every_bounded_join_is_followed_by_a_check_that_it_ended() -> None:
    found, count = _offenders()
    assert count > 100
    unlisted = sorted(found - BEST_EFFORT.keys())
    assert unlisted == [], (
        "a join with a timeout returns silently when the thread or process is "
        "still running; check it after the join (assert_task_finished from "
        "tests/bounded_threads.py, or `assert not thread.is_alive(), thread.name`) "
        "or list it in BEST_EFFORT with its reason: "
        f"{unlisted}"
    )


def test_every_best_effort_entry_still_names_an_unchecked_join() -> None:
    found, _ = _offenders()
    assert sorted(set(BEST_EFFORT) - found) == [], "stale BEST_EFFORT entries"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("def f(t):\n    t.join(timeout=5)\n", [2]),
        ("def f(t):\n    t.join(5)\n", [2]),
        ("def f(p, limit_seconds):\n    p.join(limit_seconds)\n", [2]),
        ("def f(t):\n    t.join(timeout=5)\n    assert not t.is_alive()\n", []),
        (
            "def f(t):\n    t.join(timeout=5)\n    assert_task_finished(t)\n",
            [],
        ),
        ("def f(p):\n    p.join(timeout=5)\n    assert p.exitcode is not None\n", []),
        ("def f(p):\n    p.join(timeout=5)\n    assert p.is_alive() is False\n", []),
        ("def f(p):\n    assert not p.is_alive()\n    p.join(timeout=5)\n", [3]),
        ("def f(t, u):\n    t.join(timeout=5)\n    assert not u.is_alive()\n", [2]),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    assert not any(t.is_alive() for t in ts)\n",
            [],
        ),
        (
            "def f(a, ts):\n    a.join(timeout=5)\n    for t in ts:\n"
            "        t.join(timeout=5)\n"
            "    assert not any(t.is_alive() for t in (a, *ts))\n",
            [],
        ),
        (
            "def f(ts, other):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    assert not any(t.is_alive() for t in other)\n",
            [3],
        ),
        (
            "def f(ts):\n    for t in ts:\n        t.join(timeout=5)\n"
            "    left = [t.name for t in ts if t.is_alive()]\n    assert not left\n",
            [],
        ),
        ("def f(parts):\n    return ','.join(parts)\n", []),
        ("def f(sep, parts):\n    return sep.join(parts)\n", []),
        ("def f(t):\n    t.join()\n", []),
        (
            "def f(t):\n    def inner():\n        assert not t.is_alive()\n"
            "    t.join(timeout=5)\n",
            [4],
        ),
    ],
)
def test_the_scan_flags_a_bounded_join_with_no_ended_check(
    source: str, expected: list[int]
) -> None:
    assert _unchecked_bounded_joins(source) == expected


def test_the_process_join_in_test_semantic_is_seen_and_checked() -> None:
    source = (TESTS / "test_sus_patterns" / "test_semantic.py").read_text()
    joined = [_bounded_join_receiver(n) for n in ast.walk(ast.parse(source))]
    assert [ast.unparse(j) for j in joined if j is not None] == ["proc"]
    assert _unchecked_bounded_joins(source) == []
