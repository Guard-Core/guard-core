"""Every log call that names a client address, a request URL, a header dict or a
matched value goes through a ``log_privacy`` helper; the scan refuses a raw one."""

import ast
import re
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
}


def _is_log_sink(call: ast.Call) -> list[ast.expr] | None:
    func = call.func
    if (
        isinstance(func, ast.Attribute)
        and func.attr in _LOG_METHODS
        and re.search("log", ast.unparse(func.value), re.I)
    ):
        return [*call.args, *(k.value for k in call.keywords if k.arg == "msg")]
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
