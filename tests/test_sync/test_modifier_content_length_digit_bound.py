import logging
import os
import subprocess
import sys

import pytest

from guard_core.exceptions import ResponseBodyUnavailableError
from guard_core.models import SyncSecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.sync.core.responses.modifier_body import (
    apply_modifier_with_bounded_body,
)
from guard_core.sync.core.responses.modifier_view import (
    READS_BODY_MARKER,
    ModifierResponseView,
    body_gate,
    body_gate_refusal,
    declared_content_length,
)
from tests.test_sync.conftest import MockGuardResponse, SyncMockGuardRequest

MAX_BYTES = 1000
OVERSIZED = "9" * 4301
LOGGER = logging.getLogger("modifier_content_length_digit_bound")


def _response(value: str) -> MockGuardResponse:
    return MockGuardResponse(
        "x", 200, {"content-length": value, "content-type": "application/json"}
    )


def test_a_4300_digit_length_is_parsed_and_a_4301_digit_length_is_not() -> None:
    assert declared_content_length(_response("9" * 4300)) == int("9" * 4300)
    assert declared_content_length(_response(OVERSIZED)) is None
    assert declared_content_length(_response(f" {OVERSIZED} ")) is None


@pytest.mark.parametrize("value", ["9" * 4300, OVERSIZED])
def test_a_length_past_the_digit_limit_is_over_max_bytes_never_undeclared(
    value: str,
) -> None:
    refusal = body_gate_refusal(_response(value), "GET", MAX_BYTES)
    assert refusal == (f"the declared Content-Length {value} is over {MAX_BYTES} bytes")
    assert body_gate(_response(value), "GET", MAX_BYTES)[1] is None


def test_no_digits_is_still_no_declared_length() -> None:
    assert body_gate_refusal(_response("12x"), "GET", MAX_BYTES) == (
        "the response declares no Content-Length"
    )


def _marked_modifier_asks_for_the_body(value: str) -> tuple[int, str]:
    asked: list[str] = []

    def modifier(view: GuardResponse) -> GuardResponse:
        try:
            _ = view.body
        except ResponseBodyUnavailableError as error:
            asked.append(str(error))
        return view

    setattr(modifier, READS_BODY_MARKER, True)
    response = _response(value)
    result = apply_modifier_with_bounded_body(
        modifier,
        response,
        SyncMockGuardRequest(path="/x"),
        None,
        SyncSecurityConfig(enable_redis=False),
        LOGGER,
        None,
    )
    assert result is response
    return len(asked), "".join(asked)


@pytest.mark.parametrize("digits", [4300, 4301])
def test_a_body_reading_modifier_is_refused_the_body_for_a_length_at_the_limit(
    digits: int,
) -> None:
    value = "9" * digits
    count, reason = _marked_modifier_asks_for_the_body(value)
    assert count == 1
    assert reason.endswith(
        f"the declared Content-Length {value} is over "
        f"{SyncSecurityConfig().custom_response_modifier_max_body_bytes} bytes"
    )


def test_the_lazy_view_caller_refuses_an_oversized_length_without_a_replay() -> None:
    response = _response(OVERSIZED)
    view = ModifierResponseView(response, gate_args=(response, "GET", MAX_BYTES))
    assert view.gate_refusal() == (
        f"the declared Content-Length {OVERSIZED} is over {MAX_BYTES} bytes"
    )
    assert view.__dict__["_declared"] is None


def test_zeros_past_the_limit_are_too_long_to_read_not_over_the_cap() -> None:
    zeros = "0" * 4301
    assert body_gate_refusal(_response(zeros), "GET", MAX_BYTES) == (
        "the declared Content-Length is too long to read as a number"
    )
    assert declared_content_length(_response(zeros)) is None
    assert body_gate_refusal(_response("0" * 4300), "GET", MAX_BYTES) is None


_LOW_LIMIT_PROBE = """
import sys
from guard_core.sync.core.responses import modifier_view as a
from guard_core.sync.core.responses import modifier_view as s
from tests.test_sync.conftest import MockGuardResponse
for mod in (a, s):
    def gate(value):
        r = MockGuardResponse("x", 200, {"content-length": value})
        return mod.declared_content_length(r), mod.body_gate(r, "GET", 1000)
    assert gate("9" * 640)[0] == int("9" * 640)
    assert gate("9" * 641) == (None, (
        "the declared Content-Length " + "9" * 641 + " is over 1000 bytes", None))
    too_long = "the declared Content-Length is too long to read as a number"
    assert gate("0" * 641)[1][0] == too_long
    assert gate("0" * 640)[1] == (None, 0)
print("LOW-LIMIT-OK", sys.get_int_max_str_digits())
"""


def test_the_digit_bound_is_the_interpreters_not_a_constant() -> None:
    result = subprocess.run(
        [sys.executable, "-c", _LOW_LIMIT_PROBE],
        env={**os.environ, "PYTHONINTMAXSTRDIGITS": "640"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "LOW-LIMIT-OK 640"
