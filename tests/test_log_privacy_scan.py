"""Every log call that names a client address, a request URL, a header dict or a
matched value goes through a ``log_privacy`` helper; the scan refuses a raw one."""

import ast
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent / "guard_core"
_TREES = {"async": _ROOT, "sync": _ROOT / "sync"}

_LOG_METHODS = frozenset(
    {"debug", "info", "warning", "warn", "error", "exception", "critical", "log"}
)
_HELPERS = frozenset(
    {
        "log_ip",
        "log_ip_text",
        "log_request_url",
        "log_headers",
        "log_header_value",
        "log_match",
    }
)
_CATEGORIES = {
    "client address": re.compile(
        r"(^|_)(ip|client_ip|client_host|remote_addr|ip_address|addr|peer|"
        r"connecting_ip|forwarded_for)($|_)|ip_addr",
        re.I,
    ),
    "request URL": re.compile(
        r"(^|_)(url|full_url|url_full|query|query_string|query_params|"
        r"request_line)($|_)",
        re.I,
    ),
    "header dict": re.compile(r"(^|_)(headers|header_dict|request_headers)($|_)", re.I),
    "matched value": re.compile(
        r"(^|_)(match|matched|matched_value|payload|trigger|trigger_info)($|_)", re.I
    ),
}

# The ban store names the client address it bans ``key``, ``identity`` or ``member``.
_BAN_STORE_ADDRESS = re.compile(r"(^|_)(key|identity|member|ban_key)($|_)", re.I)
_BAN_STORE_FILES = re.compile(r"^handlers/_?ipban")

# Log calls whose argument names look like request data but hold something else.
# Each entry is (file below guard_core, enclosing function, name): why it is not
# request data. A new entry is a reviewed decision, never a way to quiet the scan.
_NOT_REQUEST_DATA = {
    ("_utils/app_managers.py", "_warn_split_connection", "redis_url"): (
        "a Redis URL from the operator's config, passed through its redaction"
    ),
    ("_utils/app_managers.py", "_warn_split_connection", "_redact_redis_url"): (
        "a Redis URL from the operator's config, passed through its redaction"
    ),
    ("handlers/_ipban_sharing.py", "_ban_stands_for", "redis_url"): (
        "a Redis URL from the operator's config, passed through its redaction"
    ),
    ("handlers/_ipban_sharing.py", "_ban_stands_for", "_redact_redis_url"): (
        "a Redis URL from the operator's config, passed through its redaction"
    ),
    (
        "handlers/ipinfo_handler.py",
        "_warn_once_if_download_url_ignored",
        "download_url",
    ): ("the operator's IPInfo download address"),
    (
        "handlers/ipinfo_handler.py",
        "_warn_once_if_download_url_ignored",
        "_download_url",
    ): ("the operator's IPInfo download address"),
    ("_utils/body_reader.py", "_warn_body_inspect_bytes_cap_reached", "content_type"): (
        "a content type names a format, not a person"
    ),
    (
        "_utils/body_reader.py",
        "_warn_body_inspect_bytes_cap_reached_no_bounded_reader",
        "content_type",
    ): "a content type names a format, not a person",
    ("handlers/_cloud_azure_fetch.py", "_warn_if_service_tags_url_is_stale", "url"): (
        "the public download address of a cloud range file"
    ),
    ("handlers/_dynamic_rule_purge.py", "purge_configured_dynamic_rules", "matched"): (
        "a count of rules, not a matched value"
    ),
    ("handlers/_dynamic_rule_snapshot.py", "_read_cache_file", "path"): (
        "a cache file path on the operator's disk"
    ),
    ("handlers/_dynamic_rule_snapshot.py", "_clear_last_known_rules", "path"): (
        "a cache file path on the operator's disk"
    ),
    ("handlers/cloud_handler.py", "_warn_ranges_still_unknown", "url"): (
        "the public download address of a cloud range file"
    ),
    ("core/checks/pipeline.py", "_handle_rebuild_error", "url_path"): (
        "the URL path, which log_request_url shows too, with its credential runs "
        "masked; the query is not in it"
    ),
}


def _is_log_method(func: ast.expr) -> bool:
    """A ``.debug`` to ``.log`` call on any receiver, or ``warnings.warn``."""
    if not isinstance(func, ast.Attribute) or func.attr not in _LOG_METHODS:
        return False
    if func.attr == "warn":
        return isinstance(func.value, ast.Name) and func.value.id == "warnings"
    return True


def _is_log_sink(call: ast.Call) -> list[ast.expr] | None:
    """The arguments a log call prints: positional ones, ``msg=`` and the values of
    ``extra=``; also a callee chosen between two log methods, as in
    ``(logger.warning if public else logger.debug)(...)``."""
    func = call.func
    if _is_log_method(func) or (
        isinstance(func, ast.IfExp)
        and _is_log_method(func.body)
        and _is_log_method(func.orelse)
    ):
        return [
            *call.args,
            *(k.value for k in call.keywords if k.arg in ("msg", "extra")),
        ]
    if isinstance(func, ast.Name) and func.id == "_log_at_level":
        return call.args[2:]
    if isinstance(func, ast.Name) and func.id == "_log_exception_safely":
        return call.args[1:]
    return None


def _raw_names(node: ast.AST) -> list[str]:
    """Names in ``node`` outside every helper call."""
    if isinstance(node, ast.Call):
        callee = node.func
        called = callee.id if isinstance(callee, ast.Name) else None
        if called in _HELPERS:
            return []
    names = []
    if isinstance(node, ast.Name) and not node.id.isupper():
        names.append(node.id)
    elif isinstance(node, ast.Attribute):
        names.append(node.attr)
    for child in ast.iter_child_nodes(node):
        names.extend(_raw_names(child))
    return names


def _enclosing_function(tree: ast.Module, line: int) -> str:
    best: ast.FunctionDef | ast.AsyncFunctionDef | None = None
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.lineno <= line <= (node.end_lineno or node.lineno)
            and (best is None or node.lineno > best.lineno)
        ):
            best = node
    return getattr(best, "name", "<module>")


def raw_sites(source: str, relative: str) -> list[str]:
    """Each log call argument that names request data outside a helper call."""
    tree = ast.parse(source)
    found = []
    for call in ast.walk(tree):
        if not isinstance(call, ast.Call):
            continue
        arguments = _is_log_sink(call)
        if arguments is None:
            continue
        function = _enclosing_function(tree, call.lineno)
        for argument in arguments:
            for name in _raw_names(argument):
                kind = next(
                    (k for k, rx in _CATEGORIES.items() if rx.search(name)), None
                )
                if (
                    kind is None
                    and _BAN_STORE_FILES.match(relative)
                    and _BAN_STORE_ADDRESS.search(name)
                ):
                    kind = "client address"
                if kind and (relative, function, name) not in _NOT_REQUEST_DATA:
                    found.append(f"{relative}:{call.lineno} {kind} '{name}'")
    return found


def _tree_files(tree_root: Path) -> list[Path]:
    return sorted(
        path
        for path in tree_root.rglob("*.py")
        if tree_root is not _ROOT or "sync" not in path.relative_to(_ROOT).parts[:1]
    )


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_no_log_call_names_request_data_outside_a_helper(tree: str) -> None:
    root = _TREES[tree]
    found = [
        site
        for path in _tree_files(root)
        for site in raw_sites(path.read_text(), str(path.relative_to(root)))
    ]
    assert not found, (
        "log calls that name a client address, a URL, headers or a match without "
        "log_ip, log_ip_text, log_request_url, log_headers, log_header_value or "
        "log_match:\n" + "\n".join(found)
    )


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_every_allowed_name_still_has_its_log_call(tree: str) -> None:
    root = _TREES[tree]
    seen: set[tuple[str, str, str]] = set()
    for path in _tree_files(root):
        relative = str(path.relative_to(root))
        source = path.read_text()
        tree_ast = ast.parse(source)
        for call in ast.walk(tree_ast):
            if isinstance(call, ast.Call) and (args := _is_log_sink(call)) is not None:
                function = _enclosing_function(tree_ast, call.lineno)
                seen.update(
                    (relative, function, name)
                    for argument in args
                    for name in _raw_names(argument)
                )
    stale = sorted(set(_NOT_REQUEST_DATA) - seen)
    assert not stale, f"entries that no log call uses any more: {stale}"


_RAW_PLANTS = {
    "a raw client address": (
        'def f(client_ip):\n    logger.warning(f"from {client_ip}")\n'
    ),
    "a raw URL": 'def f(url):\n    logger.info("GET %s", url)\n',
    "a raw header dict": (
        'def f(request):\n    self.logger.error(f"Headers: {request.headers}")\n'
    ),
    "a raw match": 'def f(match):\n    _log_at_level(logger, "INFO", f"hit {match}")\n',
}


@pytest.mark.parametrize("plant", sorted(_RAW_PLANTS))
def test_the_scan_is_red_on_a_planted_raw_site(plant: str) -> None:
    assert raw_sites(_RAW_PLANTS[plant], "planted.py")


def test_the_scan_is_green_on_the_same_sites_routed_through_helpers() -> None:
    routed = (
        "def f(client_ip, url, headers, match, self):\n"
        '    logger.warning(f"from {log_ip(client_ip)}")\n'
        '    logger.info("GET %s", log_request_url(url))\n'
        '    self.logger.error(f"Headers: {log_headers(headers)}")\n'
        '    _log_at_level(logger, "INFO", f"hit {log_match(match)}")\n'
    )
    assert raw_sites(routed, "routed.py") == []


def _function(
    tree_root: Path, relative: str, name: str
) -> ast.FunctionDef | ast.AsyncFunctionDef:
    tree = ast.parse((tree_root / relative).read_text())
    return next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == name
    )


def _called_names(function: ast.AST) -> set[str]:
    return {
        node.func.id
        for node in ast.walk(function)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_the_request_context_builder_routes_its_three_values_through_helpers(
    tree: str,
) -> None:
    function = _function(
        _TREES[tree], "_utils/request_logging.py", "_extract_request_context"
    )
    (returned,) = (n for n in ast.walk(function) if isinstance(n, ast.Return))
    assert isinstance(returned.value, ast.Dict)
    routed = {
        key.value: value.func.id
        for key, value in zip(returned.value.keys, returned.value.values, strict=True)
        if isinstance(key, ast.Constant)
        and isinstance(value, ast.Call)
        and isinstance(value.func, ast.Name)
    }
    assert routed == {
        "client_ip": "log_ip",
        "url": "log_request_url",
        "headers": "log_headers",
    }


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_log_activity_routes_its_reason_and_trigger_through_the_address_helper(
    tree: str,
) -> None:
    function = _function(_TREES[tree], "_utils/request_logging.py", "log_activity")
    routed = {
        target.id
        for node in ast.walk(function)
        if isinstance(node, ast.Assign)
        and isinstance(node.value, ast.Call)
        and isinstance(node.value.func, ast.Name)
        and node.value.func.id == "log_ip_text"
        for target in node.targets
        if isinstance(target, ast.Name)
    }
    assert routed == {"reason", "trigger_info"}


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_the_detection_line_routes_the_address_and_the_match_through_helpers(
    tree: str,
) -> None:
    function = _function(
        _TREES[tree], "_utils/detection_scan.py", "_log_detected_component"
    )
    assert {"log_ip", "log_match"} <= _called_names(function)


# ---- Layer (a): where a log argument comes from -------------------------------
#
# Rule: a log argument (or an argument of a wrapper such as ``_sanitize_for_log``)
# that reads a value fed from a client address, a URL or query, or a header is
# refused unless a ``log_privacy`` helper wraps it. A value is fed when its name
# matches the client address, request URL or header dict names above, when a local
# assignment (a tuple unpack or a loop target too) takes it from such a value, or
# when a guard_core function called by name in the same tree is passed such a value
# for that parameter (one hop). A call to len, int, bool and the like is clean.
# Limit: attributes, containers, ``self`` methods, callbacks and a second hop
# through parameters are not followed, so a value that reaches a log call only
# that way is the business of the runtime marker test (test_log_privacy_markers).

_FLOW_SEEDS = (
    _CATEGORIES["client address"],
    _CATEGORIES["request URL"],
    _CATEGORIES["header dict"],
)
_CLEAN_CALLS = frozenset(
    {"len", "bool", "int", "float", "isinstance", "id", "hash", "any", "all"}
    | {"sum", "type", "range", "enumerate"}
)

# Log arguments the flow reaches that carry no client data. Each entry is
# (file below guard_core, enclosing function, source text of the argument): why.
# A new entry is a reviewed decision, never a way to quiet the scan.
_REDACTED_EXCEPTION = (
    "exception text through redact_header_value_for_display; the 'headers' in the "
    "name it was fed from is log_sensitive_headers, a set of names in the config"
)
_FLOW_NOT_CLIENT_DATA = {
    ("_utils/logging_utils.py", "_log_at_level", "msg"): (
        "the sink itself: its callers build the message through the helpers"
    ),
    ("_utils/request_logging.py", "log_activity", "msg"): (
        "the line log_activity built from the helpers"
    ),
    (
        "_utils/ip_extraction.py",
        "_warn_forwarded_header_depth_overcounts_hops",
        "unlisted_right_entries",
    ): "a count of entries",
    (
        "core/behavioral/_throttle.py",
        "_throttle_check_failed",
        'f"Error in behavior throttle ({type(error).__name__}): {safe_message}"',
    ): _REDACTED_EXCEPTION,
    (
        "core/checks/pipeline.py",
        "_handle_check_error",
        'f"Error in security check {check.check_name} " '
        'f"({type(error).__name__}): {safe_message}"',
    ): _REDACTED_EXCEPTION,
    (
        "handlers/_behavior_action_dispatch.py",
        "_execute_ban_action",
        'f"IP {log_ip(client_ip, self.config)} banned for {applied} seconds " '
        '"for behavioral " f"violation: {details}"',
    ): "the address goes through log_ip; applied is the ban duration in seconds",
    (
        "handlers/_cloud_azure_fetch.py",
        "_warn_if_service_tags_url_is_stale",
        "age_days",
    ): "a count of days since the date in a public download address",
    (
        "handlers/_dynamic_rule_application.py",
        "_apply_ip_whitelist",
        'f"Failed to whitelist ranges {ranges}: " '
        'f"{redacted_exception_text(e, self.config)}"',
    ): "network ranges from a dynamic rule payload, not an address of a request",
    **{
        (
            "handlers/_dynamic_rule_purge.py",
            "purge_dynamic_rules",
            f'counts["{key}"]',
        ): "a count of rules or bans"
        for key in ("deleted", "rewritten", "kept", "gone", "failed")
    },
}


def _reads(node: ast.AST, fed: set[str]) -> list[str]:
    """Fed names and seed names ``node`` reads outside a helper or clean call."""
    if isinstance(node, ast.Call):
        callee = node.func
        called = callee.id if isinstance(callee, ast.Name) else None
        if called in _HELPERS or called in _CLEAN_CALLS:
            return []
        parts = [*node.args, *(k.value for k in node.keywords)]
        if isinstance(callee, ast.Attribute):
            parts.append(callee.value)
        return [name for part in parts for name in _reads(part, fed)]
    if isinstance(node, ast.Name):
        return [node.id] if node.id in fed or _is_seed(node.id) else []
    own = [node.attr] if isinstance(node, ast.Attribute) and _is_seed(node.attr) else []
    return own + [n for c in ast.iter_child_nodes(node) for n in _reads(c, fed)]


def _is_seed(name: str) -> bool:
    return not name.isupper() and any(rx.search(name) for rx in _FLOW_SEEDS)


def _own_nodes(function: ast.AST) -> Iterator[ast.AST]:
    """The nodes of a function that are not inside a ``def`` nested in it. A lambda
    is an expression of the function around it, so its nodes count as its own."""
    stack = list(ast.iter_child_nodes(function))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            stack.extend(ast.iter_child_nodes(node))


def _log_calls(
    tree: ast.AST,
) -> Iterator[tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.Call, list[ast.expr]]]:
    for function in _functions(tree):
        for node in _own_nodes(function):
            if isinstance(node, ast.Call) and (args := _is_log_sink(node)) is not None:
                yield function, node, args


def _name(identifier: str) -> ast.expr:
    return ast.Name(id=identifier, ctx=ast.Store())


def _positional_parameters(arguments: ast.arguments) -> list[str]:
    return [a.arg for a in (*arguments.posonlyargs, *arguments.args)]


def _every_parameter(arguments: ast.arguments) -> list[str]:
    """posonlyargs, args, vararg, kwonlyargs and kwarg."""
    named = [*_positional_parameters(arguments), *(a.arg for a in arguments.kwonlyargs)]
    return [*named, *(a.arg for a in (arguments.vararg, arguments.kwarg) if a)]


def _default_bindings(arguments: ast.arguments) -> Iterator[tuple[str, ast.expr]]:
    """``lambda m=request.headers['x']`` and ``def f(*, m=...)``: a default is an
    expression that carries data into its parameter."""
    positional = _positional_parameters(arguments)
    yield from zip(
        positional[len(positional) - len(arguments.defaults) :],
        arguments.defaults,
        strict=True,
    )
    for keyword_only, keyword_default in zip(
        arguments.kwonlyargs, arguments.kw_defaults, strict=True
    ):
        if keyword_default is not None:
            yield keyword_only.arg, keyword_default


def _match_captures(node: ast.Match) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    """``case v:``, ``case [*rest]``, ``case {**rest}`` and ``case X() as v`` bind
    a name to (a part of) the subject."""
    for case in node.cases:
        for pattern in ast.walk(case.pattern):
            bound = getattr(pattern, "name", None) or getattr(pattern, "rest", None)
            if isinstance(bound, str):
                yield [_name(bound)], node.subject


def _call_bindings(
    callee: ast.Lambda, call: ast.Call
) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    """The arguments of a call that reach the parameters of a lambda: by position,
    by keyword, a starred argument and a ``**mapping`` to every parameter, and the
    rest to ``*args`` and ``**kwargs``."""
    arguments = callee.args
    positional = _positional_parameters(arguments)
    every = _every_parameter(arguments)
    for parameter, argument in zip(positional, call.args, strict=False):
        yield [_name(parameter)], argument
    for argument in call.args:
        if isinstance(argument, ast.Starred):
            yield from (([_name(parameter)], argument.value) for parameter in every)
        elif arguments.vararg:
            yield [_name(arguments.vararg.arg)], argument
    for keyword in call.keywords:
        if keyword.arg is None:
            yield from (([_name(parameter)], keyword.value) for parameter in every)
        elif keyword.arg in every:
            yield [_name(keyword.arg)], keyword.value
        elif arguments.kwarg:
            yield [_name(arguments.kwarg.arg)], keyword.value


def _lambda_bindings(
    function: ast.AST,
) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    """What reaches a lambda's parameters: its defaults, the arguments of an
    immediate call, of a call to the name it was assigned to, and, when it is itself
    an argument of a call (``map``, ``sorted(key=)``), every other argument of that
    call."""
    named: dict[str, ast.Lambda] = {}
    calls = []
    for node in _own_nodes(function):
        if isinstance(node, ast.Lambda):
            for parameter, default in _default_bindings(node.args):
                yield [_name(parameter)], default
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    named[target.id] = node.value
        elif isinstance(node, ast.Call):
            calls.append(node)
    for call in calls:
        callee = call.func
        if isinstance(callee, ast.Name):
            callee = named.get(callee.id, callee)
        given = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(callee, ast.Lambda):
            yield from _call_bindings(callee, call)
        for lambda_argument in (g for g in given if isinstance(g, ast.Lambda)):
            for parameter in _every_parameter(lambda_argument.args):
                for other in given:
                    if other is not lambda_argument:
                        yield [_name(parameter)], other


def _assignments(function: ast.AST) -> Iterator[tuple[list[ast.expr], ast.expr]]:
    for node in _own_nodes(function):
        if isinstance(node, ast.Assign):
            yield node.targets, node.value
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)) and node.value:
            yield [node.target], node.value
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            yield [node.target], node.iter
        elif isinstance(node, ast.NamedExpr):
            yield [node.target], node.value
        elif isinstance(node, ast.Match):
            yield from _match_captures(node)
    yield from _lambda_bindings(function)


def _fed_names(function: ast.AST, fed: set[str]) -> set[str]:
    fed = set(fed)
    for _ in range(3):
        for targets, value in _assignments(function):
            if _reads(value, fed):
                fed.update(
                    n.id
                    for t in targets
                    for n in ast.walk(t)
                    if isinstance(n, ast.Name)
                )
    return fed


def _shown(source: str, node: ast.expr) -> str:
    """The argument as written, on one line; the source text does not change with
    the interpreter the way ``ast.unparse`` does."""
    return " ".join((ast.get_source_segment(source, node) or ast.unparse(node)).split())


def _functions(tree: ast.AST) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    return [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


def _parameters_fed_by_callers(
    trees: dict[str, ast.Module],
) -> dict[tuple[str, str], set[str]]:
    by_name: dict[str, list[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]] = {}
    for relative, tree in trees.items():
        for function in _functions(tree):
            by_name.setdefault(function.name, []).append((relative, function))
    fed: dict[tuple[str, str], set[str]] = {}
    for tree in trees.values():
        for caller in _functions(tree):
            local = _fed_names(caller, set())
            for call in (n for n in ast.walk(caller) if isinstance(n, ast.Call)):
                if not isinstance(call.func, ast.Name):
                    continue
                for relative, callee in by_name.get(call.func.id, ()):
                    names = [
                        a.arg for a in (*callee.args.posonlyargs, *callee.args.args)
                    ]
                    names = names[1:] if names[:1] in (["self"], ["cls"]) else names
                    pairs = [*zip(names, call.args, strict=False)]
                    pairs += [(k.arg, k.value) for k in call.keywords if k.arg]
                    fed.setdefault((relative, callee.name), set()).update(
                        name for name, arg in pairs if _reads(arg, local)
                    )
    return fed


def flow_sites(sources: dict[str, str]) -> list[str]:
    """Each log argument fed from client data outside a helper, as
    ``file:line function 'argument'``."""
    trees = {relative: ast.parse(text) for relative, text in sources.items()}
    parameters = _parameters_fed_by_callers(trees)
    found = []
    for relative, tree in trees.items():
        fed_of = {
            f: _fed_names(f, parameters.get((relative, f.name), set()))
            for f in _functions(tree)
        }
        for function, call, arguments in _log_calls(tree):
            for argument in arguments:
                shown = _shown(sources[relative], argument)
                reads = [
                    name
                    for name in _reads(argument, fed_of[function])
                    if (relative, function.name, name) not in _NOT_REQUEST_DATA
                ]
                if (
                    reads
                    and (relative, function.name, shown) not in _FLOW_NOT_CLIENT_DATA
                ):
                    found.append(f"{relative}:{call.lineno} {function.name} '{shown}'")
    return found


def _tree_sources(tree_root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(tree_root)): path.read_text()
        for path in _tree_files(tree_root)
    }


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_no_log_argument_is_fed_from_client_data_outside_a_helper(tree: str) -> None:
    found = flow_sites(_tree_sources(_TREES[tree]))
    assert not found, (
        "log arguments fed from a client address, a URL or a header without "
        "log_ip, log_ip_text, log_request_url, log_headers, log_header_value or "
        "log_match:\n" + "\n".join(found)
    )


@pytest.mark.parametrize("tree", sorted(_TREES))
def test_every_flow_exception_still_has_its_log_argument(tree: str) -> None:
    seen = {
        (relative, function.name, _shown(text, argument))
        for relative, text in _tree_sources(_TREES[tree]).items()
        for function, _, arguments in _log_calls(ast.parse(text))
        for argument in arguments
    }
    assert sorted(set(_FLOW_NOT_CLIENT_DATA) - seen) == []


_FLOW_PLANTS = {
    "a name read directly": (
        "def f(request):\n"
        "    peer = request.client_host\n"
        '    logger.warning("from %s", peer)\n'
    ),
    "a wrapper parameter fed by a caller": (
        "def _warn(entry):\n"
        '    logger.warning("x %s", _sanitize_for_log(entry))\n'
        "def resolve(forwarded_for):\n"
        '    _warn(forwarded_for.split(",")[0])\n'
    ),
    "a decoded NAT64 address": (
        "def _warn(embedded):\n"
        '    logger.warning("embeds %s", embedded)\n'
        "def unwrap(addr):\n"
        "    embedded = decode(addr)\n"
        "    _warn(embedded)\n"
    ),
    "a value chosen between two log methods": (
        "def f(connecting_ip, public):\n"
        '    (logger.warning if public else logger.debug)(f"from {connecting_ip}")\n'
    ),
    "an extra value": (
        'def f(request):\n    logger.info("x", extra={"peer": request.client_host})\n'
    ),
}


@pytest.mark.parametrize("plant", sorted(_FLOW_PLANTS))
def test_the_flow_scan_is_red_on_a_planted_site(plant: str) -> None:
    assert flow_sites({"planted.py": _FLOW_PLANTS[plant]})


def test_the_flow_scan_is_green_on_the_same_sites_routed_through_helpers() -> None:
    routed = (
        "def _warn(entry):\n"
        '    logger.warning("x %s", _sanitize_for_log(log_ip(entry)))\n'
        "def resolve(forwarded_for, request, addr):\n"
        '    _warn(forwarded_for.split(",")[0])\n'
        '    logger.warning("from %s", log_ip(request.client_host))\n'
        '    logger.warning("n %d", len(forwarded_for))\n'
    )
    assert flow_sites({"routed.py": routed}) == []


# ---- Layer (b): where every other log argument gets its data, by key ------------
#
# Rule: each non-literal log argument that is not a bare helper call is one key,
# ``file|enclosing function|its data leaves`` (a list: two calls with the same data
# are two keys). The leaves are the sorted set of
# Names, Attributes, Calls and Subscripts the argument is built from, written by
# ``_render`` (the same on every interpreter), with the literal parts of an f-string
# dropped and a Name replaced by the leaves of what the function assigns to it,
# transitively. Rewording a message keeps its key; adding a data source to the
# message, or swapping the argument, changes it. The keys of the async tree are the
# lines of log_argument_keys.txt: a key not in the file fails the test until someone
# reads where its data comes from and adds it; a key no log argument has any more
# fails too. A sink is every ``.debug`` to ``.log`` call on any receiver,
# ``warnings.warn``, ``_log_at_level`` and ``_log_exception_safely``; the values of
# ``extra=`` count. Limit: a parameter is a leaf named after itself, so data a
# caller feeds into it, and what a helper function returns, are not followed (one
# call is one leaf), nor attributes of ``self`` set elsewhere, nor a second hop; the
# runtime marker test and the test-only strict mode (a helper that finds neither
# config nor scope raises) cover that.

_KEYS_FILE = Path(__file__).resolve().parent / "log_argument_keys.txt"
_NOT_DATA = frozenset({"self", "cls"})


def _render(node: ast.AST) -> str:
    """One node as text, the same on every interpreter (``ast.unparse`` is not)."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Constant):
        return repr(node.value)
    if isinstance(node, ast.Attribute):
        return f"{_render(node.value)}.{node.attr}"
    if isinstance(node, ast.Subscript):
        return f"{_render(node.value)}[{_render(node.slice)}]"
    if isinstance(node, ast.Call):
        given = [_render(a) for a in node.args]
        given += [f"{k.arg}={_render(k.value)}" for k in node.keywords]
        return f"{_render(node.func)}({', '.join(given)})"
    if isinstance(node, ast.JoinedStr):
        parts = (
            _render(v.value) for v in node.values if isinstance(v, ast.FormattedValue)
        )
        return f"f({', '.join(parts)})"
    children = (
        _render(c)
        for c in ast.iter_child_nodes(node)
        if not isinstance(c, ast.expr_context)
    )
    return f"{type(node).__name__}({', '.join(children)})"


_ADDING_METHODS = frozenset(
    {"append", "extend", "add", "insert", "update", "appendleft", "setdefault"}
)


def _local_values(
    function: ast.AST, outer: dict[str, list[ast.expr]] | None = None
) -> dict[str, list[ast.expr]]:
    """What each local name is filled from: assignments (also ``+=``, a loop
    target, a walrus), a value put into a local container (``parts.append(x)``),
    ``with ... as name``, ``except ... as name`` (the calls of the try body, the
    only data an exception can carry) and, for a nested function, the names of the
    functions around it (a closure variable)."""
    values: dict[str, list[ast.expr]] = {k: list(v) for k, v in (outer or {}).items()}
    if outer is not None and isinstance(
        function, (ast.FunctionDef, ast.AsyncFunctionDef)
    ):
        # A nested def's default carries data into its parameter; the defaults of a
        # top-level function stay a limit (they would re-key every public function).
        for parameter, default in _default_bindings(function.args):
            values.setdefault(parameter, []).append(default)
    for targets, value in _assignments(function):
        for target in targets:
            for name in ast.walk(target):
                if isinstance(name, ast.Name):
                    values.setdefault(name.id, []).append(value)
    for node in _own_nodes(function):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr in _ADDING_METHODS
            and isinstance(node.func.value, ast.Name)
        ):
            given = [*node.args, *(k.value for k in node.keywords)]
            values.setdefault(node.func.value.id, []).extend(given)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                for name in ast.walk(item.optional_vars or ast.Constant(value=None)):
                    if isinstance(name, ast.Name):
                        values.setdefault(name.id, []).append(item.context_expr)
        elif isinstance(node, ast.Try):
            calls = [
                n
                for statement in node.body
                for n in ast.walk(statement)
                if isinstance(n, ast.Call)
            ]
            for handler in node.handlers:
                if handler.name:
                    values.setdefault(handler.name, []).extend(calls)
    return values


def _values_by_function(
    tree: ast.AST,
) -> dict[int, dict[str, list[ast.expr]]]:
    """``_local_values`` of every function, a nested one seeing its parents'."""
    found: dict[int, dict[str, list[ast.expr]]] = {}

    def visit(node: ast.AST, outer: dict[str, list[ast.expr]] | None) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found[id(child)] = _local_values(child, outer)
                visit(child, found[id(child)])
            else:
                visit(child, outer)

    visit(tree, None)
    return found


def _leaves(
    node: ast.AST, values: dict[str, list[ast.expr]], resolving: frozenset[str]
) -> set[str]:
    if isinstance(node, ast.Constant):
        return set()
    if isinstance(node, ast.Name):
        if node.id in values and node.id not in resolving:
            return {
                leaf
                for value in values[node.id]
                for leaf in _leaves(value, values, resolving | {node.id})
            }
        return set() if node.id in _NOT_DATA else {node.id}
    own = (
        set()
        if isinstance(node, (ast.JoinedStr, ast.FormattedValue))
        else {_render(node)}
    )
    return own.union(
        *(
            _leaves(child, values, resolving)
            for child in ast.iter_child_nodes(node)
            if not isinstance(child, ast.expr_context)
        )
    )


def log_argument_keys(sources: dict[str, str]) -> list[str]:
    """One key per log argument, in a list so that two calls with the same data
    stay two keys (a call added next to an identical one is seen)."""
    keys = []
    for relative, text in sources.items():
        tree = ast.parse(text)
        values_of = _values_by_function(tree)
        for function, _, arguments in _log_calls(tree):
            values = values_of[id(function)]
            for argument in arguments:
                if _is_literal(argument) or _is_bare_helper(argument):
                    continue
                leaves = sorted(_leaves(argument, values, frozenset()))
                keys.append(
                    f"{relative}|{function.name}|{'; '.join(leaves) or '<constant>'}"
                )
    return sorted(keys)


def _is_literal(node: ast.expr) -> bool:
    if isinstance(node, ast.JoinedStr):
        return not any(isinstance(v, ast.FormattedValue) for v in node.values)
    return isinstance(node, ast.Constant)


def _is_bare_helper(node: ast.expr) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id in _HELPERS
    )


def test_every_log_argument_is_a_known_key() -> None:
    keys = Counter(log_argument_keys(_tree_sources(_ROOT)))
    known = Counter(_KEYS_FILE.read_text().splitlines())
    assert sorted((keys - known).elements()) == [], "log arguments not classified yet"
    assert sorted((known - keys).elements()) == [], "keys no log argument has any more"


def test_a_swapped_log_argument_is_a_new_key() -> None:
    before = "def f(a, b):\n    logger.warning('x %s', a)\n"
    after = "def f(a, b):\n    logger.warning('x %s', b)\n"
    assert log_argument_keys({"m.py": before}) != log_argument_keys({"m.py": after})


def test_rewording_a_message_keeps_its_key() -> None:
    shape = "def f(x):\n    message = f'{}'\n    logger.warning(message)\n"
    before = shape.format("bad value {x}")
    after = shape.format("a different {x} text")
    assert log_argument_keys({"m.py": before}) == log_argument_keys({"m.py": after})


def test_adding_a_data_source_to_a_bare_name_message_is_a_new_key() -> None:
    before = (
        "def f(x, request):\n    message = f'bad {x}'\n    logger.warning(message)\n"
    )
    after = (
        "def f(x, request):\n"
        "    message = f'bad {x} {request.headers[\"x-secret\"]}'\n"
        "    logger.warning(message)\n"
    )
    assert log_argument_keys({"m.py": before}) != log_argument_keys({"m.py": after})


def test_a_source_reached_through_two_locals_is_followed() -> None:
    before = "def f(x):\n    a = x\n    b = a\n    logger.warning('%s', b)\n"
    after = "def f(x, h):\n    a = h.value\n    b = a\n    logger.warning('%s', b)\n"
    assert log_argument_keys({"m.py": before}) != log_argument_keys({"m.py": after})
    (key,) = log_argument_keys({"m.py": after})
    assert key == "m.py|f|h; h.value"


def test_the_keys_see_extra_values_receivers_and_warnings_warn() -> None:
    planted = (
        "def f(x):\n"
        "    self.report.error(x)\n"
        "    warnings.warn(y)\n"
        "    logger.info('y', extra={'k': x})\n"
    )
    assert len(log_argument_keys({"m.py": planted})) == 3


_BYPASS_SHAPES = {
    "a value appended to a list that is joined": (
        "def f(request):\n    parts = []\n"
        "    parts.append(request.headers['x'])\n"
        "    logger.warning(', '.join(parts))\n"
    ),
    "a value in a with-as name": (
        "def f(request):\n    with ctx(request.headers['x']) as m:\n"
        "        logger.warning('%s', m)\n"
    ),
    "an except-as name": (
        "def f(request):\n    try:\n        use(request.headers['x'])\n"
        "    except Exception as e:\n        logger.warning('%s', e)\n"
    ),
    "a closure variable": (
        "def f(request):\n    note = request.headers['x']\n"
        "    def inner():\n        logger.warning('%s', note)\n    inner()\n"
    ),
    "a log call in a lambda": (
        "def f(request):\n"
        "    cb = lambda: logger.warning('%s', request.headers['x'])\n    cb()\n"
    ),
    "a lambda called where it is written": (
        "def f(request):\n"
        "    (lambda m: logger.warning('%s', m))(request.headers['x'])\n"
    ),
    "a lambda called through its name": (
        "def f(request):\n    cb = lambda m: logger.warning('%s', m)\n"
        "    cb(request.headers['x'])\n"
    ),
    "a lambda handed to map": (
        "def f(request):\n"
        "    list(map(lambda m: logger.warning('%s', m), [request.headers['x']]))\n"
    ),
    "a name captured by match": (
        "def f(request):\n    match request.headers['x']:\n        case v:\n"
        "            logger.warning('%s', v)\n"
    ),
    "a star name captured by match": (
        "def f(request):\n    match request.headers['x']:\n"
        "        case [*rest]:\n            logger.warning('%s', rest)\n"
    ),
    "a lambda default": (
        "def f(request):\n"
        "    cb = lambda m=request.headers['x']: logger.warning('%s', m)\n    cb()\n"
    ),
    "a lambda keyword-only default": (
        "def f(request):\n"
        "    cb = lambda *, m=request.headers['x']: logger.warning('%s', m)\n    cb()\n"
    ),
    "a nested def default": (
        "def f(request):\n    def inner(m=request.headers['x']):\n"
        "        logger.warning('%s', m)\n    inner()\n"
    ),
    "a lambda *args": (
        "def f(request):\n"
        "    (lambda *a: logger.warning('%s', a))(request.headers['x'])\n"
    ),
    "a lambda **kwargs": (
        "def f(request):\n"
        "    (lambda **k: logger.warning('%s', k))(m=request.headers['x'])\n"
    ),
    "a lambda called with **mapping": (
        "def f(request):\n    kw = {'m': request.headers['x']}\n"
        "    (lambda m: logger.warning('%s', m))(**kw)\n"
    ),
    "a value added with +=": (
        "def f(request):\n    text = 'a'\n    text += request.headers['x']\n"
        "    logger.warning(text)\n"
    ),
}


@pytest.mark.parametrize("shape", sorted(_BYPASS_SHAPES))
def test_a_data_source_reached_by_a_bypass_shape_is_a_new_key(shape: str) -> None:
    plain = _BYPASS_SHAPES[shape].replace("request.headers['x']", "'literal'")
    with_data = _BYPASS_SHAPES[shape]
    assert log_argument_keys({"m.py": plain}) != log_argument_keys({"m.py": with_data})
    assert any("request.headers" in k for k in log_argument_keys({"m.py": with_data}))


def test_two_log_calls_with_the_same_data_are_two_keys() -> None:
    twice = "def f(x):\n    logger.warning('%s', x)\n    logger.error('%s', x)\n"
    assert len(log_argument_keys({"m.py": twice})) == 2


# ---- the AST list of helper calls (DESIGN-K3b B) and the cache rule ----------------

# The helpers whose output depends on the settings (the log helpers, and the address
# canonicalizing and list matching that warn through them), each with the number of
# positional arguments that includes the config.
_HELPER_ARGUMENTS = {
    "log_ip": 2,
    "log_ip_text": 2,
    "log_request_url": 2,
    "log_headers": 3,
    "log_header_value": 2,
    "log_match": 3,
    "_canonicalize_ip": 3,
    "_peer_address_for_matching": 3,
    "_ip_in_list": 5,
}
# What counts as holding a config: a config, a LogPrivacy (``privacy``), a patterns
# manager (``patterns``, ``patterns_manager``, whose ``_scan_config()`` is the
# config), or ``self.config``.
_HOLDERS = re.compile(
    r"\b(config|patterns|patterns_manager|privacy)\b|self\.config|self\._scan_config"
)

# Helper calls with no config passed, in a function that holds none of a config, a
# LogPrivacy, a patterns manager or self.config, each with why. These are the call
# sites that still reach the helpers' fallback (the strictest live log_client_ip
# mode); a new one is a reviewed decision.
_NO_CONFIG_IN_REACH = {
    ("_utils/block_events.py", "build_block_payload"): (
        "builds the on_block hook payload; it canonicalizes the address only when "
        "no client_ip was cached on the request state, and its caller "
        "(fire_block_hook) passes the sensitive-field sets, not the config"
    ),
    ("_utils/whitelist_match.py", "_exact_key"): (
        "canonicalizes a list entry (an operator's setting, not a client address) "
        "inside the lru_cached entry-index builder, whose key is (entries, mode, "
        "NAT64 table): a config never goes into a cached function"
    ),
    ("core/checks/helpers.py", "is_ip_in_blacklist"): (
        "matches a list entry against the client address; its callers pass the "
        "NAT64 table, not the config"
    ),
    ("core/checks/helpers.py", "is_ip_in_whitelist"): (
        "matches a list entry against the client address; its callers pass the "
        "NAT64 table, not the config"
    ),
    ("core/checks/_ip_ban_read.py", "_route_blacklist_matches"): (
        "matches a route's own blacklist entries; it takes the route config and the "
        "NAT64 table, not the app's config"
    ),
    ("handlers/_ipban_rule_exempt.py", "rule_ban_target"): (
        "canonicalizes the address of a rule ban; its callers (the ban managers) "
        "pass the NAT64 table, not the config"
    ),
    ("handlers/_security_headers_events.py", "validate_csp_report"): (
        "a method of the headers manager, which holds no config; it logs the page "
        "addresses a browser reports"
    ),
    ("handlers/cloud_handler.py", "is_cloud_ip"): (
        "a public method that keeps v4.4.0's two arguments; the manager holds no "
        "config, and a request-cost pin runs it with none"
    ),
    ("handlers/cloud_handler.py", "get_cloud_provider_details"): (
        "a public method that keeps v4.4.0's two arguments; the manager holds no config"
    ),
}


def _helper_calls_in(source: str, relative: str) -> list[tuple[str, str, str]]:
    found = []
    for function in ast.walk(ast.parse(source)):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        holds = bool(_HOLDERS.search(ast.unparse(function)))
        for call in ast.walk(function):
            if (
                isinstance(call, ast.Call)
                and isinstance(call.func, ast.Name)
                and call.func.id in _HELPER_ARGUMENTS
                and len(call.args) < _HELPER_ARGUMENTS[call.func.id]
                and not any(k.arg == "config" for k in call.keywords)
            ):
                found.append((relative, function.name, "holds" if holds else "none"))
    return found


def _helper_calls_without_a_config() -> list[tuple[str, str, str]]:
    root = Path(__file__).resolve().parent.parent / "guard_core"
    found = []
    for path in sorted(root.rglob("*.py")):
        relative = str(path.relative_to(root))
        if relative.startswith("sync/") or path.name == "log_privacy.py":
            continue
        found += _helper_calls_in(path.read_text(), relative)
    return found


def test_every_helper_call_without_a_config_is_in_a_function_that_holds_none() -> None:
    holding = [
        (f, fn) for f, fn, holds in _helper_calls_without_a_config() if holds == "holds"
    ]
    assert sorted(set(holding)) == [], "a config, patterns or self.config is in reach"


def test_the_helper_calls_without_a_config_are_the_listed_ones() -> None:
    none_in_reach = {
        (f, fn) for f, fn, holds in _helper_calls_without_a_config() if holds == "none"
    }
    assert sorted(none_in_reach) == sorted(_NO_CONFIG_IN_REACH)


def test_no_cached_function_takes_a_config() -> None:
    root = Path(__file__).resolve().parent.parent / "guard_core"
    offenders = []
    for path in sorted(root.rglob("*.py")):
        if str(path.relative_to(root)).startswith("sync/"):
            continue
        for function in ast.walk(ast.parse(path.read_text())):
            if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            if not any(
                re.search(r"(lru_)?cache", ast.unparse(d))
                for d in function.decorator_list
            ):
                continue
            for argument in (*function.args.args, *function.args.kwonlyargs):
                text = ast.unparse(argument)
                if argument.arg in {"config", "patterns"} or "SecurityConfig" in text:
                    offenders.append((path.name, function.name, argument.arg))
    assert offenders == []


@pytest.mark.parametrize(
    "holder", ["config", "privacy", "patterns_manager", "patterns"]
)
def test_a_config_a_log_privacy_or_a_patterns_manager_counts_as_a_holder(
    holder: str,
) -> None:
    source = f"def f(request, {holder}):\n    return _canonicalize_ip(request.host)\n"
    assert _helper_calls_in(source, "m.py") == [("m.py", "f", "holds")]


def test_a_helper_call_with_nothing_in_reach_is_listed_as_none() -> None:
    source = "def f(request):\n    return _canonicalize_ip(request.host)\n"
    assert _helper_calls_in(source, "m.py") == [("m.py", "f", "none")]


def test_a_helper_call_that_passes_the_config_is_not_listed() -> None:
    source = (
        "def f(request, privacy):\n    return _canonicalize_ip(h, config=privacy)\n"
    )
    assert _helper_calls_in(source, "m.py") == []


_NAMED_LIMITS = {
    "a helper that fills an out parameter": (
        "def f(request):\n    out = []\n    fill(out, request.headers['x'])\n"
        "    logger.warning('%s', out)\n"
    ),
    "setattr on an object that is logged": (
        "def f(request, o):\n    setattr(o, 'm', request.headers['x'])\n"
        "    logger.warning('%s', o.m)\n"
    ),
}


@pytest.mark.parametrize("limit", sorted(_NAMED_LIMITS))
def test_a_named_limit_of_the_key_walk_is_still_a_limit(limit: str) -> None:
    """The docs name these as what the key walk does not follow. A fix makes the
    sentence stale, so this pin goes red and the sentence is then edited."""
    plain = _NAMED_LIMITS[limit].replace("request.headers['x']", "'literal'")
    with_data = _NAMED_LIMITS[limit]
    assert log_argument_keys({"m.py": plain}) == log_argument_keys({"m.py": with_data})


def test_the_sync_tree_has_one_call_without_a_config_that_the_async_tree_has_not() -> (
    None
):
    """``handlers/ratelimit_handler.py`` of the sync tree is kept by hand and
    canonicalizes the address and matches the exempt list with neither the NAT64
    table nor the config, where the async tree passes both. The docs name it; a fix
    turns this pin red and the sentence is then edited."""
    root = Path(__file__).resolve().parent.parent / "guard_core" / "sync"
    sync_only = set()
    for path in sorted(root.rglob("*.py")):
        relative = str(path.relative_to(root))
        if path.name != "log_privacy.py":
            sync_only |= {
                (f, fn) for f, fn, _ in _helper_calls_in(path.read_text(), relative)
            }
    async_side = {(f, fn) for f, fn, _ in _helper_calls_without_a_config()}
    assert sorted(sync_only - async_side) == [
        ("handlers/ratelimit_handler.py", "check_rate_limit_by_ip")
    ]
