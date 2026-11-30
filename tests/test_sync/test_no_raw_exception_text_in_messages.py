import ast
from pathlib import Path

import pytest

import guard_core

_ENGINE = Path(guard_core.__file__).resolve().parent
_EXCEPTION_ANNOTATION_WORDS = ("Exception", "Error", "BaseException")
_LOG_METHODS = frozenset(
    {"debug", "info", "warning", "error", "exception", "critical", "log"}
)
_TEXT_OF = frozenset({"str", "repr"})


def _is_exception_parameter(arg: ast.arg) -> bool:
    return arg.annotation is not None and any(
        word in ast.unparse(arg.annotation) for word in _EXCEPTION_ANNOTATION_WORDS
    )


def _bare_exception_name(node: ast.expr, names: set[str]) -> str | None:
    """The name of the caught exception whose text ``node`` carries: the name,
    ``str``/``repr`` of it, an attribute or item of it (``e.args[0]``) or a method
    called on any of those; ``e.__class__`` and what hangs off it name a type, never
    the text. A name assigned from such text carries it too. Accepted limit: the
    exception passed as an argument to another call is not followed, except to a
    log call and to ``join`` (a generator expression over it is not followed)."""
    while True:
        if isinstance(node, ast.Attribute) and node.attr == "__class__":
            return None
        if isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        elif isinstance(node, ast.Call):
            is_text_of = (
                isinstance(node.func, ast.Name)
                and node.func.id in _TEXT_OF
                and len(node.args) == 1
            )
            node = node.args[0] if is_text_of else node.func
        else:
            break
    if isinstance(node, ast.Name) and node.id in names:
        return node.id
    return None


def _raw_exception_text_in(source: str) -> list[tuple[int, str, str]]:
    found: list[tuple[int, str, str]] = []

    def note(node: ast.AST, how: str, name: str | None) -> None:
        if name is not None:
            found.append((getattr(node, "lineno", 0), how, name))

    def visit(node: ast.AST, names: set[str]) -> None:
        if isinstance(node, ast.ExceptHandler) and node.name:
            names = {*names, node.name}
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            names = {
                *names,
                *(
                    arg.arg
                    for arg in node.args.posonlyargs
                    + node.args.args
                    + node.args.kwonlyargs
                    if _is_exception_parameter(arg)
                ),
            }
        if isinstance(node, ast.Assign) and _bare_exception_name(node.value, names):
            names.update(t.id for t in node.targets if isinstance(t, ast.Name))
        if isinstance(node, ast.FormattedValue):
            note(node, "f-string", _bare_exception_name(node.value, names))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            for operand in (node.left, node.right):
                note(operand, "concatenation", _bare_exception_name(operand, names))
        if isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add):
            note(
                node.value,
                "augmented concatenation",
                _bare_exception_name(node.value, names),
            )
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in _LOG_METHODS:
                for arg in node.args:
                    note(arg, "log argument", _bare_exception_name(arg, names))
                for keyword in node.keywords:
                    if keyword.arg == "msg":
                        note(
                            keyword.value,
                            "log keyword",
                            _bare_exception_name(keyword.value, names),
                        )
            if node.func.attr == "join":
                for arg in node.args:
                    for item in (
                        arg.elts if isinstance(arg, (ast.List, ast.Tuple)) else [arg]
                    ):
                        note(item, "join", _bare_exception_name(item, names))
            if node.func.attr == "format":
                for arg in [*node.args, *(kw.value for kw in node.keywords)]:
                    note(arg, "str.format", _bare_exception_name(arg, names))
        if (
            isinstance(node, ast.BinOp)
            and isinstance(node.op, ast.Mod)
            and isinstance(node.left, ast.Constant)
        ):
            operands = node.right.elts if isinstance(node.right, ast.Tuple) else []
            for operand in operands or [node.right]:
                note(operand, "% format", _bare_exception_name(operand, names))
        for child in ast.iter_child_nodes(node):
            visit(child, names)

    visit(ast.parse(source), set())
    return found


def _guard_core_loggers_left_unmasked(source: str) -> list[int]:
    tree = ast.parse(source)
    masking_names = {
        alias.asname or alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
        if alias.name == "masking_tracebacks"
    }
    masked = {
        id(arg)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and ast.unparse(node.func) in masking_names
        for arg in node.args
    }
    lines = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "logging.getLogger"
            and node.args
            and id(node) not in masked
        ):
            target = node.args[0]
            engine_named = isinstance(target, ast.Constant) and str(
                target.value
            ).startswith("guard_core")
            if engine_named or ast.unparse(target) == "__name__":
                lines.append(node.lineno)
    return lines


def _in_handler(statement: str, name: str = "e") -> str:
    return f"try:\n    pass\nexcept Exception as {name}:\n    {statement}\n"


_PLANTED = {
    "plain": _in_handler("logger.error(f'x {e}')"),
    "str-call": _in_handler("logger.error(f'x {str(e)}')"),
    "repr-conversion": _in_handler("logger.error(f'x {e!r}')"),
    "continuation-line": _in_handler(
        "logger.error(\n        'a '\n        f'b {failure}'\n    )", "failure"
    ),
    "log-argument": _in_handler("logger.warning('x %s', e)"),
    "percent": _in_handler("m = 'x %s' % e"),
    "format-call": _in_handler("m = 'x {}'.format(e)"),
    "reason-of-an-event": _in_handler("r = dict(reason=f'x {e}')"),
    "raised-text": _in_handler("raise KeyError(f'x {e}') from e"),
    "exception-parameter": (
        "def f(error: Exception | None) -> None:\n    logger.error(f'x {error}')\n"
    ),
    "nested-function": _in_handler("def g():\n        return f'x {e}'"),
    "concatenation-after-text": _in_handler("m = 'x ' + str(e)"),
    "concatenation-before-text": _in_handler("m = str(e) + '...'"),
    "concatenation-with-repr": _in_handler("m = '...' + repr(e)"),
    "concatenation-with-the-name": _in_handler("m = 'x ' + e"),
    "concatenation-in-the-middle": _in_handler("m = 'a ' + str(e) + ' b'"),
    "concatenation-in-a-log-call": _in_handler("logger.error('x ' + str(e))"),
    "attribute-in-an-f-string": _in_handler("logger.error(f'x {e.args}')"),
    "item-of-an-attribute": _in_handler("logger.error(f'x {e.args[0]!r}')"),
    "attribute-in-str": _in_handler("logger.warning('x %s', str(e.args))"),
    "attribute-in-repr": _in_handler("m = f'x {repr(e.args)}'"),
    "attribute-concatenated": _in_handler("m = 'x ' + str(e.args)"),
    "method-of-the-text": _in_handler("logger.error(f'x {str(e).strip()}')"),
    "method-of-an-attribute": _in_handler("logger.error(f'x {e.args[0].lower()}')"),
    "the-text-as-the-message": _in_handler("logger.error(str(e))"),
    "the-repr-as-the-message": _in_handler("logger.warning(repr(e))"),
    "the-name-as-the-message": _in_handler("logger.info(e)"),
    "the-text-on-a-logger-made-in-place": _in_handler(
        "logging.getLogger('x').error(str(e))"
    ),
    "augmented-text": _in_handler("m = ''\n    m += str(e)"),
    "augmented-repr": _in_handler("m = ''\n    m += repr(e)"),
    "alias-of-the-text": _in_handler("msg = str(e)\n    logger.error(msg)"),
    "alias-of-the-repr-in-an-f-string": _in_handler(
        "msg = repr(e)\n    logger.error(f'x {msg}')"
    ),
    "alias-of-an-alias": _in_handler("a = str(e)\n    b = a\n    logger.error(b)"),
    "join-of-the-text": _in_handler("m = ', '.join([str(e)])"),
    "join-of-the-repr-in-a-log-call": _in_handler(
        "logger.error(', '.join((repr(e), 'x')))"
    ),
    "join-of-the-arguments": _in_handler("m = ', '.join(e.args)"),
    "keyword-message": _in_handler("logger.error(msg=str(e))"),
    "keyword-message-of-the-name": _in_handler("logger.warning(msg=e)"),
}

_ALLOWED = {
    "helper": _in_handler("logger.error(f'x {redacted_exception_text(e)}')"),
    "type-name": _in_handler("logger.error(f'x {type(e).__name__}')"),
    "exc-info": _in_handler("logger.error('x', exc_info=e)"),
    "chained": _in_handler("raise KeyError('x') from e"),
    "concatenation-of-the-type-name": _in_handler("m = 'x ' + type(e).__name__"),
    "concatenation-of-the-helper": _in_handler("m = 'x ' + redacted_exception_text(e)"),
    "concatenation-of-other-text": _in_handler("m = 'x ' + str(other)"),
    "attribute-of-another-name": _in_handler("logger.error(f'x {other.args}')"),
    "length-of-an-attribute": _in_handler("logger.error(f'x {len(e.args)}')"),
    "the-name-after-the-handler": _in_handler("pass") + "logger.error(f'{e}')\n",
    "class-name-in-an-f-string": _in_handler(
        "logger.error(f'x {e.__class__.__name__}')"
    ),
    "class-name-as-the-message": _in_handler("logger.error(e.__class__.__name__)"),
    "augmented-type-name": _in_handler("m = ''\n    m += type(e).__name__"),
    "augmented-other-text": _in_handler("m = ''\n    m += str(other)"),
    "alias-of-the-type-name": _in_handler(
        "msg = type(e).__name__\n    logger.error(msg)"
    ),
    "alias-of-the-helper": _in_handler(
        "msg = redacted_exception_text(e)\n    logger.error(msg)"
    ),
    "join-of-other-text": _in_handler("m = ', '.join([str(other)])"),
    "join-of-the-type-name": _in_handler("m = ', '.join([type(e).__name__])"),
    "keyword-exc-info": _in_handler("logger.error('x', exc_info=e)"),
    "keyword-message-of-the-helper": _in_handler(
        "logger.error(msg=redacted_exception_text(e))"
    ),
}


@pytest.mark.parametrize("kind", list(_PLANTED))
def test_the_scan_refuses_raw_exception_text_planted_as(kind: str) -> None:
    assert _raw_exception_text_in(_PLANTED[kind])


@pytest.mark.parametrize("kind", list(_ALLOWED))
def test_the_scan_allows_the_helper_and_the_bare_exception_object(kind: str) -> None:
    assert _raw_exception_text_in(_ALLOWED[kind]) == []


def test_no_engine_module_writes_raw_exception_text_into_a_message() -> None:
    assert len(list(_ENGINE.rglob("*.py"))) > 300
    raw: list[str] = []
    for path in sorted(_ENGINE.rglob("*.py")):
        for line, how, name in _raw_exception_text_in(path.read_text("utf-8")):
            raw.append(f"{path.relative_to(_ENGINE.parent)}:{line} {how} {name}")
    assert raw == []


def test_every_engine_logger_is_made_through_masking_tracebacks() -> None:
    direct: list[str] = []
    for path in sorted(_ENGINE.rglob("*.py")):
        for line in _guard_core_loggers_left_unmasked(path.read_text("utf-8")):
            direct.append(f"{path.relative_to(_ENGINE.parent)}:{line}")
    assert direct == []


@pytest.mark.parametrize(
    "source",
    [
        'log = logging.getLogger("guard_core.sync.handlers.x")\n',
        "log = logging.getLogger(__name__)\n",
    ],
)
def test_the_scan_refuses_an_engine_logger_made_without_the_mask(
    source: str,
) -> None:
    assert _guard_core_loggers_left_unmasked(source)


_IMPORT = "from guard_core.sync._utils.sensitive_names import masking_tracebacks"
_ALIASED = f"{_IMPORT} as _masking_tracebacks"
_ENGINE_LOGGER = 'logging.getLogger("guard_core.sync.handlers.x")'


@pytest.mark.parametrize(
    "source",
    [
        f"{_IMPORT}\nlog = masking_tracebacks({_ENGINE_LOGGER})\n",
        f"{_ALIASED}\nlog = _masking_tracebacks({_ENGINE_LOGGER})\n",
    ],
    ids=["public-name", "alias"],
)
def test_the_scan_allows_an_engine_logger_made_with_the_mask(source: str) -> None:
    assert _guard_core_loggers_left_unmasked(source) == []


@pytest.mark.parametrize(
    "source",
    [
        f"{_ALIASED}\nlog = {_ENGINE_LOGGER}\n",
        f"{_ALIASED}\nlog = other({_ENGINE_LOGGER})\n",
        f"{_ALIASED}\nlog = masking_tracebacks({_ENGINE_LOGGER})\n",
        f"from guard_core.x import other as _masking_tracebacks\n"
        f"log = _masking_tracebacks({_ENGINE_LOGGER})\n",
    ],
    ids=["plain", "other-function", "alias-not-the-bound-name", "other-aliased"],
)
def test_the_scan_refuses_what_the_helper_import_does_not_cover(source: str) -> None:
    assert _guard_core_loggers_left_unmasked(source)
