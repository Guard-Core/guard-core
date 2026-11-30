import gc
import random
import tracemalloc
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

import pytest

from guard_core._utils import body_content_scan, body_form_scan
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import _scan_request_body, detect_penetration_attempt
from tests.conftest import MockGuardRequest
from tests.multipart_site_measure import measure_cell, peak_pairs, side_only_bytes
from tests.test_detection.test_multipart_leaf_equals_stdlib import _SHAPES_FOR_COST

_ONE_MIB = 1048576
_BOUNDARY = "livememoryboundary"
_LIVE_BUDGET_BYTES = 3 * _ONE_MIB
_PEAK_BUDGET_BYTES = 8 * _ONE_MIB
_P = ParamSpec("_P")
_R = TypeVar("_R")


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _recording_live_memory(
    original: Callable[_P, _R], live: list[int]
) -> Callable[_P, _R]:
    def _spy(*args: _P.args, **kwargs: _P.kwargs) -> _R:
        live.append(tracemalloc.get_traced_memory()[0])
        return original(*args, **kwargs)

    return _spy


def _binary_upload() -> bytes:
    head = (
        f'--{_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="upload.dat"\r\nContent-Type: application/octet-stream\r\n\r\n'
    ).encode()
    tail = f"\r\n--{_BOUNDARY}--\r\n".encode()
    blob = random.Random(1).randbytes(_ONE_MIB - len(head) - len(tail))
    return head + blob + tail


def _upload_request() -> MockGuardRequest:
    body = _binary_upload()
    return MockGuardRequest(
        method="POST",
        body_content=body,
        headers={
            "content-type": f"multipart/form-data; boundary={_BOUNDARY}",
            "content-length": str(len(body)),
        },
    )


def _whole_body_config() -> SecurityConfig:
    return SecurityConfig(
        detection_max_file_inspect_bytes=_ONE_MIB,
        detection_max_body_inspect_bytes=_ONE_MIB,
    )


async def test_the_decoded_body_is_released_before_the_multipart_parts_are_scanned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    request = _upload_request()
    config = _whole_body_config()
    live_at_part_scan: list[int] = []
    monkeypatch.setattr(
        body_content_scan,
        "_scan_body_field",
        _recording_live_memory(body_content_scan._scan_body_field, live_at_part_scan),
    )
    tracemalloc.start()
    try:
        result = await detect_penetration_attempt(request, config)
    finally:
        tracemalloc.stop()

    assert not result.is_threat
    assert live_at_part_scan
    assert max(live_at_part_scan) < _LIVE_BUDGET_BYTES


async def test_a_megabyte_binary_upload_peaks_within_a_few_megabytes() -> None:
    config = _whole_body_config()
    # The first request of a process compiles and imports what every later one reuses
    # (the cold peak is that one-time work, not the scan): one request outside the
    # window, so the measured one meets the same state alone and in a whole file.
    await detect_penetration_attempt(_upload_request(), config)
    request = _upload_request()
    gc.collect()
    tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        result = await detect_penetration_attempt(request, config)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()

    assert not result.is_threat
    assert peak < _PEAK_BUDGET_BYTES


def _without_timings(
    result: tuple[bool, str, list[dict]],
) -> tuple[bool, str, list[dict]]:
    detected, trigger, threats = result
    return (
        detected,
        trigger,
        [
            {k: v for k, v in threat.items() if k != "execution_time"}
            for threat in threats
        ],
    )


@pytest.mark.parametrize(
    ("content_type", "body"),
    [
        ("application/json", b'{"q": "<script>alert(1)</script>", "n": "caf\xc3\xa9"}'),
        ("application/x-www-form-urlencoded", b"q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
        ("text/plain", b"plain \xff\xfe <script>alert(1)</script>"),
        ("application/json", b'{"clean": "caf\xc3\xa9"}'),
    ],
)
async def test_a_body_given_as_bytes_scans_like_its_decoded_string(
    content_type: str, body: bytes
) -> None:
    decoded = body.decode("utf-8", errors="surrogateescape")

    async def _scan(raw: str | bytes) -> tuple[bool, str, list[dict]]:
        return await _scan_request_body(
            raw, content_type, set(), None, "203.0.113.9", "case", None
        )

    from_bytes = await _scan(body)
    from_text = await _scan(decoded)

    assert _without_timings(from_bytes) == _without_timings(from_text)


_NESTING_BOUNDARY = "B1"
_NESTING_CONTENT_TYPE = f"multipart/form-data; boundary={_NESTING_BOUNDARY}"
_PACKAGE = body_form_scan.__name__.removesuffix("._utils.body_form_scan")


def _nested_body(depth: int) -> str:
    body = (
        f"--B{depth}\r\nContent-Type: text/plain\r\n\r\ninnermost\r\n--B{depth}--\r\n"
    )
    for level in range(depth - 1, 0, -1):
        body = (
            f"--B{level}\r\nContent-Type: multipart/mixed; boundary=B{level + 1}"
            f"\r\n\r\n{body}--B{level}--\r\n"
        )
    return body


def _flat_body(size: int) -> str:
    return (
        f'--{_NESTING_BOUNDARY}\r\nContent-Disposition: form-data; name="file"; '
        'filename="a.txt"\r\nContent-Type: text/plain\r\n\r\n'
        + "lorem ipsum " * (size // 12)
        + f"\r\n--{_NESTING_BOUNDARY}--\r\n"
    )


@pytest.mark.parametrize("as_bytes", [False, True], ids=["str", "bytes"])
def test_a_body_shorter_than_one_read_is_parsed_with_no_reader_held(
    monkeypatch: pytest.MonkeyPatch, as_bytes: bool
) -> None:
    built: list[object] = []

    class _SpyReader(body_form_scan._HeaderThenBody):
        def __init__(self, header: str, body: str | bytes) -> None:
            built.append(self)
            super().__init__(header, body)

    monkeypatch.setattr(body_form_scan, "_HeaderThenBody", _SpyReader)
    text = _nested_body(65)
    raw: str | bytes = text.encode() if as_bytes else text

    leaves = body_form_scan._multipart_leaf_parts(raw, _NESTING_CONTENT_TYPE)

    assert leaves is not None
    assert len(leaves) == 1
    assert not built


def _values_body(fields: int, empties: int) -> str:
    # the engine counts 4 values for a field part, 2 for an empty one, 5 for the request
    parts = "".join(
        f'--{_NESTING_BOUNDARY}\r\nContent-Disposition: form-data; name="f{i}"\r\n\r\n'
        f"v{i}\r\n"
        for i in range(fields)
    ) + "".join(
        f'--{_NESTING_BOUNDARY}\r\nContent-Disposition: form-data; name="e{i}"'
        "\r\n\r\n\r\n"
        for i in range(empties)
    )
    return parts + f"--{_NESTING_BOUNDARY}--\r\n"


# the flat uploads' traced-memory maximum moves between an early and a late mode from
# one launch to the next: two launches there, one elsewhere
_FLAT_LAUNCHES = 2


def _measured(
    body: str, form: str, cap: int | None, launches: int = 1
) -> dict[str, Any]:
    # tests/multipart_site_measure.py: fresh processes per side and step, the same
    # request run once under a no-op profiler first, every run on the fixed clock from
    # 0, every snapshot after a collect; the allocation sites read after the parse and
    # at every peak index any launch finds (D-366). Per point: the bytes head holds at
    # sites in code only head runs, and the bytes the standard feed holds at sites in
    # code only it runs.
    cell = {"label": "cell", "body": body, "form": form, "cap": cap}
    measured = measure_cell(_PACKAGE, cell, launches=launches)
    assert measured["cap_line"]["head"] == measured["cap_line"]["reference"]
    return measured


def _assert_head_holds_no_more_at_its_own_sites(measured: dict[str, Any]) -> None:
    # calls: the same on every launch (the clock starts every run from 0)
    assert len({tuple(sorted(calls.items())) for calls in measured["calls"]}) == 1
    for launch, held in enumerate(measured["launches"]):
        for point in measured["points"]:
            for side in ("head", "reference"):
                # nothing was collected, and no function's def line carries bytes
                # left by the profiler's first run of it
                assert held[point][side]["collected"] == 0
                assert held[point][side]["def_line"] == 0
            ours, reference = side_only_bytes(measured, point, launch)
            assert ours <= reference, (point, launch)
        for ours, reference in peak_pairs(measured, launch):
            assert ours <= reference, launch


@pytest.mark.parametrize("form", ["str", "bytes"])
@pytest.mark.parametrize(
    ("kind", "size"),
    [("nested", 65), ("flat", 19571), ("flat", 52631), ("flat", 341771)],
)
def test_a_standard_parsed_upload_holds_no_more_at_its_own_sites_than_the_standard_feed(
    kind: str, size: int, form: str
) -> None:
    body = _nested_body(size) if kind == "nested" else _flat_body(size)

    measured = _measured(body, form, None, _FLAT_LAUNCHES if kind == "flat" else 1)

    print(f"SIDE-ONLY {kind} {size} {form}", measured["peak_indices"])
    assert not measured["cap_line"]["head"]
    _assert_head_holds_no_more_at_its_own_sites(measured)


@pytest.mark.parametrize("shape", ["close_after_part_0", "close_after_open"])
def test_a_body_closed_early_holds_no_more_at_its_own_sites_than_the_standard_feed(
    shape: str,
) -> None:
    measured = _measured(_SHAPES_FOR_COST[shape](65), "bytes", None)

    print(f"SIDE-ONLY {shape} 65 bytes", measured["peak_indices"])
    assert not measured["cap_line"]["head"]
    _assert_head_holds_no_more_at_its_own_sites(measured)


@pytest.mark.parametrize(
    ("fields", "empties", "cap", "cap_line"),
    [
        (126, 1, None, False),
        (127, 0, 513, False),
        (127, 0, 512, True),
    ],
    ids=["below-cap", "at-cap", "one-over-a-config-cap"],
)
def test_a_request_at_or_past_the_value_cap_holds_no_more_at_its_own_sites(
    fields: int, empties: int, cap: int | None, cap_line: bool
) -> None:
    measured = _measured(_values_body(fields, empties), "bytes", cap)

    print(f"SIDE-ONLY values {fields}+{empties} cap {cap}", measured["peak_indices"])
    assert bool(measured["cap_line"]["head"]) is cap_line
    _assert_head_holds_no_more_at_its_own_sites(measured)
