import asyncio
import contextvars
import importlib
import logging
import pkgutil
import re
import sys
import types
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, Protocol, cast
from unittest.mock import patch

import pytest

import guard_core
from guard_core import utils
from guard_core._utils import (
    body_content_scan,
    body_form_scan,
    detection_scan,
    scan_remainder,
)
from guard_core._utils.body_content_scan import _scan_request_body
from guard_core._utils.detection_config import _DEFAULT_MAX_SCAN_VALUES
from guard_core._utils.detection_scan import LazyPreview, _scan_value_budget
from guard_core._utils.pattern_source_redaction import _redacting_patterns
from guard_core.detection_engine import truncation
from guard_core.handlers import _suspatterns_regex
from guard_core.handlers.suspatterns_handler import (
    DetectionResult,
    SusPatternsManager,
    sus_patterns_handler,
)
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_multipart_body, detect_penetration_attempt
from tests.conftest import MockGuardRequest

_CONTENT_TYPE = "multipart/form-data; boundary=B0"
_ATTACK = "<script>alert(1)</script>"
_CONFIG = SecurityConfig(excluded_detection_body_fields={"skipme"})
_ATTACK_PLACES = ("first", "middle", "last")


def multipart_body(
    parts: int, attack_at: int | None, *, excluded_attack: bool = False
) -> bytes:
    pieces = [
        '--B0\r\nContent-Disposition: form-data; name="skipme"\r\n\r\n'
        + (_ATTACK if excluded_attack else "excluded")
        + "\r\n"
    ]
    for index in range(parts):
        value = _ATTACK if index == attack_at else f"clean {index}"
        pieces.append(
            f'--B0\r\nContent-Disposition: form-data; name="f{index}"\r\n'
            f"Content-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\n{value}\r\n"
        )
    pieces.append("--B0--\r\n")
    return "".join(pieces).encode()


def attack_at_place(parts: int, place: str) -> int:
    return {"first": 0, "middle": parts // 2, "last": parts - 1}[place]


def multipart_request(body: bytes, client_host: str) -> MockGuardRequest:
    return MockGuardRequest(
        method="POST",
        client_host=client_host,
        body_content=body,
        headers={"content-type": _CONTENT_TYPE, "content-length": str(len(body))},
    )


async def is_threat(body: bytes, client_host: str = "10.9.0.1") -> bool:
    request = multipart_request(body, client_host)
    return (await detect_penetration_attempt(request, _CONFIG)).is_threat


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


@pytest.mark.parametrize("parts", [64, 65, 600])
async def test_an_attack_is_detected_after_another_request_too(parts: int) -> None:
    attack = multipart_body(parts + 1, parts)
    clean = multipart_body(parts + 1, None)

    before = await is_threat(attack, "10.9.0.1")
    await is_threat(clean, "10.9.0.2")
    after = await is_threat(attack, "10.9.0.3")

    assert (before, after) == (True, True)


@pytest.mark.parametrize("clean_is_text", [True, False])
@pytest.mark.parametrize("parts", [64, 65, 600])
async def test_direct_use_of_the_multipart_helper_keeps_no_state_between_calls(
    parts: int, clean_is_text: bool
) -> None:
    attack = multipart_body(parts + 1, parts)
    clean = multipart_body(parts + 1, None)
    clean_wire = clean.decode() if clean_is_text else clean

    async def scan(body: str | bytes, host: str) -> bool:
        return bool(
            (
                await _scan_multipart_body(
                    body, _CONTENT_TYPE, {"skipme"}, None, host, "c", None
                )
            )[0]
        )

    before = await scan(attack, "10.9.0.1")
    await scan(clean_wire, "10.9.0.2")
    after = await scan(attack, "10.9.0.3")

    assert (before, after) == (True, True)


@pytest.mark.parametrize("parts", [64, 600])
async def test_direct_use_of_the_request_body_helper_keeps_no_state_between_calls(
    parts: int,
) -> None:
    attack = multipart_body(parts + 1, parts)
    clean = multipart_body(parts + 1, None)

    async def scan(body: str | bytes, host: str) -> bool:
        return bool(
            (
                await _scan_request_body(
                    body, _CONTENT_TYPE, {"skipme"}, None, host, "c", None
                )
            )[0]
        )

    before = await scan(attack, "10.9.0.1")
    await scan(clean, "10.9.0.2")
    after = await scan(attack, "10.9.0.3")

    assert (before, after) == (True, True)


@pytest.mark.parametrize("parts", [1, 10, 511, 512, 513, 600, 5000])
@pytest.mark.parametrize("place", _ATTACK_PLACES)
async def test_an_attack_in_any_part_is_detected_at_every_part_count(
    parts: int, place: str
) -> None:
    body = multipart_body(parts, attack_at_place(parts, place))

    assert await is_threat(body) is True


@pytest.mark.parametrize("parts", [1, 10, 511, 512, 513, 600, 5000])
async def test_an_excluded_field_holding_an_attack_stays_excluded_at_every_part_count(
    parts: int,
) -> None:
    body = multipart_body(parts, None, excluded_attack=True)

    assert await is_threat(body) is False


async def test_two_concurrent_requests_each_get_their_own_verdict(  # async-only
) -> None:
    attack = multipart_body(600, 599)
    clean = multipart_body(600, None)

    verdicts = await asyncio.gather(
        is_threat(attack, "10.9.1.1"), is_threat(clean, "10.9.1.2")
    )

    assert verdicts == [True, False]


async def test_fifty_mixed_requests_overlapped_each_get_their_own_verdict(  # async-only
) -> None:
    attack = multipart_body(600, 599)
    clean = multipart_body(600, None)
    bodies = [attack if index % 2 == 0 else clean for index in range(50)]

    verdicts = await asyncio.gather(
        *[is_threat(body, f"10.9.2.{index}") for index, body in enumerate(bodies)]
    )

    assert verdicts == [index % 2 == 0 for index in range(50)]


class _ClockThatRunsOutInTheRemainder:
    def __init__(self) -> None:
        self.armed = False
        self.now = 0.0

    def cpu_seconds(self) -> float:
        if self.armed:
            self.now += 1.0
        return self.now


@pytest.fixture
def remainder_clock() -> Iterator[_ClockThatRunsOutInTheRemainder]:
    clock = _ClockThatRunsOutInTheRemainder()
    real_groups = scan_remainder._SurfaceRemainder.groups

    def groups(self: scan_remainder._SurfaceRemainder) -> object:
        clock.armed = True
        return real_groups(self)

    with (
        patch.object(detection_scan, "_thread_cpu_seconds", clock.cpu_seconds),
        patch.object(scan_remainder._SurfaceRemainder, "groups", groups),
    ):
        yield clock


@pytest.mark.usefixtures("remainder_clock")
async def test_a_remainder_that_runs_out_of_scan_time_is_never_a_clean_verdict() -> (
    None
):
    config = SecurityConfig(detection_max_scan_seconds=0.5, fail_secure=True)
    request = multipart_request(multipart_body(5000, 4999), "10.9.3.1")

    result = await detect_penetration_attempt(request, config)

    assert result.is_threat or result.body_read_error == "failed"


_EXPORTED_PATHS = [
    pytest.param(utils, "_scan_multipart_body", id="utils-multipart"),
    pytest.param(utils, "_scan_request_body", id="utils-request-body"),
    pytest.param(body_content_scan, "_scan_multipart_body", id="content-multipart"),
    pytest.param(body_content_scan, "_scan_request_body", id="content-request-body"),
    pytest.param(body_form_scan, "_scan_multipart_body", id="form-multipart"),
]


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_every_import_path_of_an_exported_helper_keeps_no_state_between_calls(
    module: object, name: str
) -> None:
    helper = getattr(module, name)
    attack = multipart_body(65, 64)
    clean = multipart_body(65, None)

    async def scan(body: bytes, host: str) -> bool:
        return bool(
            (await helper(body, _CONTENT_TYPE, {"skipme"}, None, host, "c", None))[0]
        )

    before = await scan(attack, "10.9.0.1")
    await scan(clean, "10.9.0.2")
    after = await scan(attack, "10.9.0.3")

    assert (before, after) == (True, True)


def test_the_engine_calls_an_internal_name_and_every_export_is_the_wrapper() -> None:
    engine_request = getattr(body_content_scan, "_scan_request_body_in_budget", None)
    engine_multipart = getattr(body_form_scan, "_scan_multipart_body_in_budget", None)

    assert engine_request is not None
    assert engine_multipart is not None
    assert engine_request is not body_content_scan._scan_request_body
    assert engine_multipart is not body_form_scan._scan_multipart_body
    assert utils._scan_multipart_body is body_form_scan._scan_multipart_body
    assert body_content_scan._scan_multipart_body is body_form_scan._scan_multipart_body
    assert utils._scan_request_body is body_content_scan._scan_request_body


def _open_budget_state() -> tuple[object, ...]:
    skips = detection_scan._scan_skips.get()
    assert skips is not None
    return (
        detection_scan._scanned_value_count.get(),
        detection_scan._scanned_char_count.get(),
        detection_scan._scan_time_spent.get(),
        skips.count,
        skips.categories,
        skips.semantic_excluded,
    )


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_a_direct_call_inside_an_open_budget_scans_in_full_and_restores_it(
    module: object, name: str
) -> None:
    helper = getattr(module, name)

    with detection_scan._scan_value_budget(512):
        detection_scan._scanned_value_count.set(500)
        detection_scan._scanned_char_count.set(7)
        detection_scan._scan_time_spent.set(3.0)
        skips = detection_scan._scan_skips.get()
        assert skips is not None
        skips.count = 2
        skips.categories = frozenset({"xss"})
        before = _open_budget_state()

        result = await helper(
            multipart_body(65, 64),
            _CONTENT_TYPE,
            {"skipme"},
            None,
            "10.9.7.1",
            "c",
            None,
        )

        assert result[0] is True
        assert detection_scan._scan_skips.get() is skips
        assert _open_budget_state() == before
        assert before[0] == 500


class _ClockPastTheDefaultCap:
    now = 0.0

    def cpu_seconds(self) -> float:
        self.now += 11.0
        return self.now


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_a_direct_call_inside_an_open_budget_stops_at_its_own_default_time_cap(
    module: object, name: str
) -> None:
    helper = getattr(module, name)

    with detection_scan._scan_value_budget(512, max_scan_seconds=60.0):
        detection_scan._scan_time_spent.set(3.0)
        skips = detection_scan._scan_skips.get()
        before = _open_budget_state()
        with patch.object(
            detection_scan, "_thread_cpu_seconds", _ClockPastTheDefaultCap().cpu_seconds
        ):
            detected, _, threats = await helper(
                multipart_body(65, 64),
                _CONTENT_TYPE,
                {"skipme"},
                None,
                "10.9.7.2",
                "c",
                None,
            )

        assert detected is True
        assert {item["pattern"] for item in threats} == {"scan_time_budget_exhausted"}
        assert detection_scan._scan_skips.get() is skips
        assert _open_budget_state() == before
        assert before[2] == 3.0


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_a_helper_that_raises_mid_scan_leaves_fresh_state_for_the_next_calls(
    module: object, name: str
) -> None:
    helper = getattr(module, name)
    attack = multipart_body(600, 599)
    real_part = body_form_scan._scan_multipart_part

    async def part_that_raises(
        exclusion_key: str | None,
        label: str,
        value: str,
        excluded_body_fields: set[str],
        enabled_categories: set[str] | None,
        client_ip: str,
        correlation_id: str,
        log_level: str | None,
        sensitive_body_fields: frozenset[str] = frozenset(),
        sensitive_params: frozenset[str] = frozenset(),
        *,
        patterns: SusPatternsManager | None = None,
    ) -> tuple[bool, str, list[dict]] | None:
        if "<script>" in value:
            raise RuntimeError("a part that raises")
        return await real_part(
            exclusion_key,
            label,
            value,
            excluded_body_fields,
            enabled_categories,
            client_ip,
            correlation_id,
            log_level,
            sensitive_body_fields,
            sensitive_params,
            patterns=patterns,
        )

    with patch.object(body_form_scan, "_scan_multipart_part", part_that_raises):
        with pytest.raises(RuntimeError):
            await helper(attack, _CONTENT_TYPE, {"skipme"}, None, "10.9.8.1", "c", None)

    assert detection_scan._scan_skips.get() is None
    assert detection_scan._scanned_value_count.get() == 0
    direct = await helper(
        multipart_body(65, 64), _CONTENT_TYPE, {"skipme"}, None, "10.9.8.2", "c", None
    )
    assert direct[0] is True
    assert await is_threat(multipart_body(65, 64), "10.9.8.3") is True


_WRAPPED = [
    pytest.param(
        body_form_scan,
        "_scan_multipart_body",
        "_scan_multipart_body_in_budget",
        id="multipart",
    ),
    pytest.param(
        body_content_scan,
        "_scan_request_body",
        "_scan_request_body_in_budget",
        id="request-body",
    ),
]


class TraceFunction(Protocol):
    def __call__(
        self, frame: types.FrameType, event: str, arg: object, /
    ) -> "TraceFunction | None": ...


async def own_frame_counts(
    code: types.CodeType, function: Callable[..., Any], *args: object
) -> tuple[int, int]:
    opcodes = c_calls = 0

    def tracer(frame: types.FrameType, event: str, arg: object) -> TraceFunction | None:
        nonlocal opcodes
        if frame.f_code is not code:
            return None
        frame.f_trace_opcodes = True
        opcodes += event == "opcode"
        return tracer

    def profiler(frame: types.FrameType, event: str, arg: object) -> None:
        nonlocal c_calls
        c_calls += event == "c_call" and frame.f_code is code

    previous_trace, previous_profile = sys.gettrace(), sys.getprofile()
    sys.settrace(tracer)
    sys.setprofile(profiler)
    try:
        await function(*args)
    finally:
        sys.settrace(previous_trace)
        sys.setprofile(previous_profile)
    return opcodes, c_calls


@pytest.mark.parametrize(("module", "name", "internal_name"), _WRAPPED)
async def test_an_exported_wrapper_costs_no_more_than_a_budget_around_the_internal(
    module: object, name: str, internal_name: str
) -> None:
    wrapper = getattr(module, name)
    internal = getattr(module, internal_name)
    args = (
        multipart_body(1, None),
        _CONTENT_TYPE,
        {"skipme"},
        None,
        "10.9.6.1",
        "c",
        None,
    )

    async def baseline(
        raw_body: bytes,
        content_type: str,
        excluded_body_fields: set[str],
        enabled_categories: set[str] | None,
        client_ip: str,
        correlation_id: str,
        log_level: str | None,
        sensitive_body_fields: frozenset[str] = frozenset(),
        sensitive_params: frozenset[str] = frozenset(),
        *,
        patterns: SusPatternsManager | None = None,
    ) -> object:
        with _scan_value_budget(_DEFAULT_MAX_SCAN_VALUES, patterns=patterns):
            return await internal(
                raw_body,
                content_type,
                excluded_body_fields,
                enabled_categories,
                client_ip,
                correlation_id,
                log_level,
                sensitive_body_fields,
                sensitive_params,
                patterns=patterns,
            )

    with (
        patch.object(truncation, "_EVENT_LOOP_SLICE_SECONDS", 1e9),
        patch.object(_suspatterns_regex, "_EVENT_LOOP_SLICE_SECONDS", 1e9),
    ):
        for _ in range(4):
            await own_frame_counts(wrapper.__code__, wrapper, *args)
            await own_frame_counts(baseline.__code__, baseline, *args)
        first = await own_frame_counts(wrapper.__code__, wrapper, *args)
        second = await own_frame_counts(wrapper.__code__, wrapper, *args)
        base = await own_frame_counts(baseline.__code__, baseline, *args)

    assert first == second
    assert first[0] <= base[0]
    assert first[1] <= base[1]


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_two_tasks_calling_a_helper_never_see_each_others_counts(  # async-only
    module: object, name: str
) -> None:
    helper = getattr(module, name)

    async def scan(body: bytes, host: str) -> bool:
        return bool(
            (await helper(body, _CONTENT_TYPE, {"skipme"}, None, host, "c", None))[0]
        )

    verdicts = await asyncio.gather(
        scan(multipart_body(600, 599), "10.9.9.1"),
        scan(multipart_body(600, None), "10.9.9.2"),
        scan(multipart_body(600, 599), "10.9.9.3"),
    )

    assert verdicts == [True, False, True]


class RecordingPatterns:
    def __init__(self, real: SusPatternsManager) -> None:
        self.real = real
        self.calls = 0
        self.redacting: list[object] = []

    async def detect(
        self,
        content: str,
        ip_address: str,
        context: str = "unknown",
        correlation_id: str | None = None,
        enabled_categories: set[str] | None = None,
        *,
        content_preview: "str | LazyPreview | None" = None,
    ) -> DetectionResult:
        self.calls += 1
        self.redacting.append(_redacting_patterns.get())
        return await self.real.detect(
            content,
            ip_address,
            context,
            correlation_id,
            enabled_categories,
            content_preview=content_preview,
        )

    def as_manager(self) -> SusPatternsManager:
        return cast(SusPatternsManager, self)

    def __getattr__(self, name: str) -> object:
        return getattr(self.real, name)


def _scan_values_cap_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [
        record
        for record in caplog.records
        if "scanned once more as one block" in str(record.msg)
        and "detection_max_scan_values" in str(record.msg)
    ]


@pytest.mark.parametrize(("module", "name", "internal_name"), _WRAPPED)
async def test_a_direct_call_is_bounded_by_the_default_value_cap(
    module: object,
    name: str,
    internal_name: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    wrapper = getattr(module, name)
    internal = getattr(module, internal_name)
    body = multipart_body(_DEFAULT_MAX_SCAN_VALUES + 7, _DEFAULT_MAX_SCAN_VALUES + 6)
    args = (body, _CONTENT_TYPE, {"skipme"}, None, "10.9.9.1", "c", None)
    stub = RecordingPatterns(sus_patterns_handler)
    reference = RecordingPatterns(sus_patterns_handler)

    with caplog.at_level(logging.WARNING):
        detected, _, threats = await wrapper(*args, patterns=stub.as_manager())
    cap_lines = _scan_values_cap_lines(caplog)
    with _scan_value_budget(_DEFAULT_MAX_SCAN_VALUES, patterns=reference.as_manager()):
        reference_result = await internal(*args, patterns=reference.as_manager())

    assert len(cap_lines) == 1
    assert cap_lines[0].args is not None
    assert cap_lines[0].args == (_DEFAULT_MAX_SCAN_VALUES, "10.9.9.1")
    assert stub.calls == reference.calls
    assert stub.calls > 0
    assert detected is True
    assert threats
    assert reference_result[0] is True


_SECRET_BODY = "TOPSECRETBODYVALUE"
_SECRET_PARAM = "TOPSECRETPARAMVALUE"
_SENSITIVE_BODY_FIELDS = frozenset({"bodysecret"})
_SENSITIVE_PARAMS = frozenset({"qsecret"})
_REDACTION_CONFIG = SecurityConfig(
    log_sensitive_body_fields=set(_SENSITIVE_BODY_FIELDS),
    log_sensitive_params=set(_SENSITIVE_PARAMS),
    log_suspicious_level="WARNING",
)


_PLAIN_CONFIG = SecurityConfig(log_suspicious_level="WARNING")


def _form_part(field: str, value: str) -> bytes:
    return (
        f'--B0\r\nContent-Disposition: form-data; name="{field}"\r\n\r\n'
        f"{value}\r\n--B0--\r\n"
    ).encode()


_URLENCODED = "application/x-www-form-urlencoded"
_REDACTION_BODIES = [
    pytest.param(
        _form_part("bodysecret", f"{_SECRET_BODY} {_ATTACK}"),
        _CONTENT_TYPE,
        id="multipart-body-field",
    ),
    pytest.param(
        _form_part("qsecret", f"{_SECRET_PARAM} {_ATTACK}"),
        _CONTENT_TYPE,
        id="multipart-param-name",
    ),
    pytest.param(
        f"qsecret={_ATTACK}".encode(), _URLENCODED, id="urlencoded-param-name"
    ),
    pytest.param(
        f"bodysecret={_ATTACK}".encode(), _URLENCODED, id="urlencoded-body-field"
    ),
]


def _detection_lines(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("Potential attack detected")
    ]


_REDACTION_CASES = [
    pytest.param(
        body_form_scan,
        "_scan_multipart_body",
        case.values[0],
        case.values[1],
        id=f"multipart-{case.id}",
    )
    for case in _REDACTION_BODIES
    if case.values[1] == _CONTENT_TYPE
] + [
    pytest.param(
        body_content_scan,
        "_scan_request_body",
        case.values[0],
        case.values[1],
        id=f"request-body-{case.id}",
    )
    for case in _REDACTION_BODIES
]


@pytest.mark.parametrize(("module", "name", "body", "content_type"), _REDACTION_CASES)
@pytest.mark.parametrize("named", [True, False])
async def test_a_direct_call_redacts_what_the_engine_redacts(
    module: object,
    name: str,
    body: bytes,
    content_type: str,
    named: bool,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body_fields = _SENSITIVE_BODY_FIELDS if named else frozenset()
    params = _SENSITIVE_PARAMS if named else frozenset()
    config = (
        _REDACTION_CONFIG if named else SecurityConfig(log_suspicious_level="WARNING")
    )
    request = MockGuardRequest(
        method="POST",
        client_host="10.9.9.2",
        body_content=body,
        headers={"content-type": content_type, "content-length": str(len(body))},
    )
    stub = RecordingPatterns(sus_patterns_handler)
    default_manager = RecordingPatterns(sus_patterns_handler)
    monkeypatch.setattr(
        "guard_core.handlers.suspatterns_handler.active_sus_patterns",
        lambda: default_manager.as_manager(),
    )

    with caplog.at_level(logging.WARNING):
        engine = await detect_penetration_attempt(request, config)
        engine_lines = _detection_lines(caplog)
        caplog.clear()
        direct = await getattr(module, name)(
            body,
            content_type,
            set(),
            None,
            "10.9.9.2",
            "c",
            "WARNING",
            body_fields,
            params,
            patterns=stub.as_manager(),
        )
        direct_lines = _detection_lines(caplog)

    assert engine.is_threat is True
    assert direct[0] is True
    assert direct[1] in engine.trigger_info
    assert engine_lines
    assert direct_lines == engine_lines
    assert stub.calls >= 1
    assert all(seen is stub for seen in stub.redacting)
    assert default_manager.calls == 0


def _every_guard_core_context_var() -> list[contextvars.ContextVar[Any]]:
    for module_info in pkgutil.walk_packages(guard_core.__path__, "guard_core."):
        importlib.import_module(module_info.name)
    found: dict[int, contextvars.ContextVar[Any]] = {}
    for module_name, module in list(sys.modules.items()):
        if module_name != "guard_core" and not module_name.startswith("guard_core."):
            continue
        for value in list(vars(module).values()):
            if isinstance(value, contextvars.ContextVar):
                found[id(value)] = value
    return list(found.values())


def _context_vars_declared_in_source() -> int:
    declaration = re.compile(r"\bContextVar\(")
    return sum(
        len(declaration.findall(path.read_text()))
        for root in guard_core.__path__
        for path in Path(root).rglob("*.py")
    )


def _effective_value(var: contextvars.ContextVar[Any]) -> object:
    try:
        return var.get()
    except LookupError:
        return "<no value and no default>"


def _contents_of(value: object) -> object:
    if isinstance(value, (list, set, dict)):
        return type(value)(value)
    if hasattr(value, "__dict__"):
        return dict(vars(value))
    slots = getattr(type(value), "__slots__", ())
    return {slot: getattr(value, slot, None) for slot in slots}


def _snapshot_of_every_context_var() -> dict[
    contextvars.ContextVar[Any], tuple[object, object]
]:
    return {
        var: (value, _contents_of(value))
        for var in _every_guard_core_context_var()
        for value in [_effective_value(var)]
    }


def _changed_context_vars(
    before: dict[contextvars.ContextVar[Any], tuple[object, object]],
) -> list[str]:
    changed = []
    for var, (value, contents) in before.items():
        now = _effective_value(var)
        if now is not value or _contents_of(now) != contents:
            changed.append(var.name)
    return changed


@pytest.mark.parametrize(("module", "name"), _EXPORTED_PATHS)
async def test_a_direct_call_inside_an_open_budget_changes_no_context_var(
    module: object, name: str
) -> None:
    helper = getattr(module, name)

    cpu_mark_token = detection_scan._scan_cpu_mark.set(1.5)
    try:
        with detection_scan._scan_value_budget(512):
            detection_scan._scanned_value_count.set(500)
            detection_scan._scanned_char_count.set(7)
            detection_scan._scan_time_spent.set(3.0)
            detection_scan._scan_char_cap.set(777)
            detection_scan._scan_char_cap_warned.set(True)
            detection_scan._scan_time_cap_warned.set(True)
            detection_scan._json_depth_warned.set(True)
            skips = detection_scan._scan_skips.get()
            assert skips is not None
            skips.count = 2
            skips.categories = frozenset({"xss"})
            before = _snapshot_of_every_context_var()

            result = await helper(
                multipart_body(65, 64),
                _CONTENT_TYPE,
                {"skipme"},
                None,
                "10.9.7.3",
                "c",
                None,
            )

            assert result[0] is True
            assert len(before) == _context_vars_declared_in_source()
            assert _changed_context_vars(before) == []
    finally:
        detection_scan._scan_cpu_mark.reset(cpu_mark_token)
