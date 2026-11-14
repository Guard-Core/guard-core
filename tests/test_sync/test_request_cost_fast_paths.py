import sys
from collections.abc import Callable, Iterator
from types import FrameType
from typing import Any, cast

import pytest

from guard_core.sync._utils.request_path import has_routing_anomaly
from guard_core.sync._utils.route_gate import (
    floor_extension_token,
    might_be_a_gated_probe,
    might_be_a_static_file,
)
from guard_core.sync.core.checks.base import SecurityCheck
from guard_core.sync.core.checks.pipeline import SecurityCheckPipeline
from guard_core.sync.core.responses.factory import _merge_planned_into_foreign_headers
from guard_core.sync.core.validation import path_matching
from guard_core.sync.core.validation.path_matching import (
    _has_routing_anomaly_in_any_decoding,
)
from guard_core.sync.handlers._security_headers_plan import HeaderPlan
from guard_core.sync.handlers.security_headers_handler import ResolvedHeaders
from guard_core.sync.protocols.request_protocol import SyncGuardRequest

_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]

PLAIN_PATHS = ["/r0", "/", "", "/a/b/c", "/a/b/", "abc", "/users/42/orders", "/x-y_z"]
ANOMALOUS_PATHS = [
    "//a",
    "/a//b",
    "/a//",
    "/./a",
    "/a/./b",
    "/a/../b",
    "/a/.;x/b",
    "/a/..",
    "/a%2fb",
    "/a%2Eb",
    "/a%5cb",
    "/a\\b",
    "/%2e%2e/a",
    "/%252e%252e/a",
    "/.hidden",
    "/a/.hidden/b",
]


def _old_has_routing_anomaly(url_path: str) -> bool:
    if "\\" in url_path or "%2e" in url_path.lower():
        return True
    if "%2f" in url_path.lower() or "%5c" in url_path.lower():
        return True
    segments = url_path.split("/")[1:]
    if segments and segments[-1] == "":
        segments.pop()
    return any(
        segment == "" or segment.split(";", 1)[0] in (".", "..") for segment in segments
    )


def _lines_executed(function: Callable[..., object], *args: object) -> int:
    target = function.__code__
    seen = {"lines": 0}

    def tracer(frame: FrameType, event: str, arg: object) -> _Tracer | None:
        if frame.f_code is not target:
            return None
        if event == "line":
            seen["lines"] += 1
        return tracer

    sys.settrace(tracer)
    try:
        function(*args)
    finally:
        sys.settrace(None)
    return seen["lines"]


def _python_calls_named(
    name: str, function: Callable[..., object], *args: object
) -> int:
    seen = {"calls": 0}

    def profiler(frame: FrameType, event: str, arg: object) -> None:
        if event == "call" and frame.f_code.co_name == name:
            seen["calls"] += 1

    sys.setprofile(profiler)
    try:
        function(*args)
    finally:
        sys.setprofile(None)
    return seen["calls"]


@pytest.mark.parametrize("path", PLAIN_PATHS + ANOMALOUS_PATHS)
def test_routing_anomaly_answer_is_unchanged(path: str) -> None:
    assert has_routing_anomaly(path) is _old_has_routing_anomaly(path)


@pytest.mark.parametrize("path", PLAIN_PATHS)
def test_a_plain_path_is_judged_in_two_lines(path: str) -> None:
    assert _lines_executed(has_routing_anomaly, path) <= 2


def test_a_path_without_percent_is_never_percent_decoded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(value: str) -> str | None:
        raise AssertionError("a path without a percent sign was decoded")

    monkeypatch.setattr(path_matching, "_decode_percent_once", refuse)
    assert _has_routing_anomaly_in_any_decoding("/r0") is False
    assert _has_routing_anomaly_in_any_decoding("/a/../b") is True


@pytest.mark.parametrize("path", ["/a%2e%2e/b", "/%252e%252e/a", "/a%41b"])
def test_percent_decoding_still_judges_each_round(path: str) -> None:
    expected = path != "/a%41b"
    assert _has_routing_anomaly_in_any_decoding(path) is expected


@pytest.mark.parametrize("path", PLAIN_PATHS)
def test_a_path_without_a_dot_has_no_extension_and_no_normalizing(path: str) -> None:
    assert floor_extension_token(path) is None
    assert might_be_a_static_file(path) is False
    assert (
        _python_calls_named("normalized_last_segment", floor_extension_token, path) == 0
    )
    assert (
        _python_calls_named("normalized_last_segment", might_be_a_static_file, path)
        == 0
    )


@pytest.mark.parametrize(
    "path",
    [
        "/a.php",
        "/index.html",
        "/a.b.c",
        "/dir.d/file",
        "/x/readme.txt",
        "/wp-admin/x",
        "/WP-LOGIN.php?x=1",
        "/plain",
        "/pom.xml",
        "/a;b.png/",
    ],
)
def test_gate_answers_follow_the_last_segment_and_the_named_tokens(path: str) -> None:
    lowered = path.split("?", 1)[0].lower()
    named = any(
        token in lowered
        for token in (
            "wp-admin wp-login wp-content wp-includes wp-config administrator "
            "xmlrpc management config_dump credentials system version language "
            "readme.txt readme.md changelog pom.xml build.gradle appsettings.json "
            "crossdomain.xml inicio.htm"
        ).split()
    )
    assert might_be_a_gated_probe(path) is (
        floor_extension_token(path) is not None or named
    )


def test_the_named_token_scan_runs_without_a_generator_frame() -> None:
    assert _python_calls_named("<genexpr>", might_be_a_gated_probe, "/r0") == 0


class _Plain(SecurityCheck):
    def __init__(self) -> None:
        pass

    @property
    def check_name(self) -> str:
        return "plain"

    def check(self, request: SyncGuardRequest) -> None:
        return None


class _Identity(_Plain):
    wanted = False

    @property
    def check_name(self) -> str:
        return "identity"

    @property
    def needs_route_identity(self) -> bool:
        return self.wanted


def _asks(pipeline: SecurityCheckPipeline) -> bool:
    return pipeline.needs_route_identity


def test_checks_that_do_not_override_route_identity_are_not_asked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    asked = {"count": 0}

    def counting(self: SecurityCheck) -> bool:
        asked["count"] += 1
        return False

    monkeypatch.setattr(SecurityCheck, "needs_route_identity", property(counting))
    pipeline = SecurityCheckPipeline([_Plain(), _Plain(), _Plain()])
    assert not _asks(pipeline)
    assert not _asks(pipeline)
    assert asked["count"] == 0


def test_an_overriding_check_is_asked_on_every_read_and_edits_are_seen() -> None:
    identity = _Identity()
    pipeline = SecurityCheckPipeline([_Plain(), identity])
    assert not _asks(pipeline)
    identity.wanted = True
    assert _asks(pipeline)
    identity.wanted = False
    assert not _asks(pipeline)
    late = _Identity()
    late.wanted = True
    pipeline.add_check(late)
    assert _asks(pipeline)
    assert pipeline.remove_check("identity") is True
    assert not _asks(pipeline)


class _Headers:
    def __init__(self, initial: dict[str, str]) -> None:
        self.data = dict(initial)
        self.writes: list[str] = []

    def keys(self) -> Iterator[str]:
        return iter(self.data)

    def __contains__(self, name: str) -> bool:
        return name.lower() in {key.lower() for key in self.data}

    def __setitem__(self, name: str, value: str) -> None:
        self.writes.append(name)
        self.data[name] = value


def _resolved(forced: frozenset[str] = frozenset()) -> ResolvedHeaders:
    resolved = ResolvedHeaders(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "SAMEORIGIN",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-site",
            "X-Download-Options": "noopen",
            "X-Permitted-Cross-Domain-Policies": "none",
            "X-XSS-Protection": "0",
        }
    )
    resolved.forced = forced
    resolved.plan_merge()
    return resolved


def test_the_plan_carries_its_names_and_lowered_names() -> None:
    resolved = _resolved()
    assert isinstance(resolved.plan, HeaderPlan)
    assert resolved.plan.names == tuple(resolved)
    assert resolved.plan.lowered == frozenset(name.lower() for name in resolved)


def test_a_response_with_none_of_the_headers_takes_all_in_plan_order() -> None:
    resolved = _resolved()
    headers = _Headers({"content-type": "text/plain"})
    _merge_planned_into_foreign_headers(
        cast(Any, headers), resolved, resolved.plan or ()
    )
    assert headers.writes == list(resolved)


def test_a_response_holding_a_planned_header_keeps_the_per_header_rules() -> None:
    resolved = _resolved(forced=frozenset({"referrer-policy"}))
    headers = _Headers({"x-frame-options": "DENY", "referrer-policy": "origin"})
    _merge_planned_into_foreign_headers(
        cast(Any, headers), resolved, resolved.plan or ()
    )
    assert headers.data["x-frame-options"] == "DENY"
    assert "X-Frame-Options" not in headers.writes
    assert headers.data["Referrer-Policy"] == "no-referrer"


def test_the_merge_body_runs_a_handful_of_lines_when_nothing_clashes() -> None:
    resolved = _resolved()
    headers = _Headers({"content-type": "text/plain"})
    lines = _lines_executed(
        _merge_planned_into_foreign_headers,
        cast(Any, headers),
        resolved,
        resolved.plan or (),
    )
    assert lines <= 10 + 2 * len(resolved)
