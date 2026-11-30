import logging
import time
from collections.abc import Callable
from unittest.mock import AsyncMock, MagicMock

import pytest

from guard_core._utils.request_logging import (
    redact_blob_for_display,
    redact_endpoint_for_display,
    redact_header_value_for_display,
    redact_url_for_display,
)
from guard_core._utils.sensitive_names import mask_credential_runs
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.handlers.suspatterns_handler import (
    SusPatternsManager,
    sus_patterns_handler,
)
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt, send_agent_event
from tests.conftest import MockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
_UPPER_DIGITS = "ABCDEFGH01234567"

FAMILIES: dict[str, str] = {
    "stripe-sk-live": "sk_" + "live_" + _ALPHA,
    "stripe-sk-test": "sk_" + "test_" + _ALPHA,
    "stripe-rk-live": "rk_" + "live_" + _ALPHA,
    "stripe-rk-test": "rk_" + "test_" + _ALPHA,
    "stripe-pk-live": "pk_" + "live_" + _ALPHA,
    "aws-akia": "AK" + "IA" + _UPPER_DIGITS,
    "aws-asia": "AS" + "IA" + _UPPER_DIGITS,
    "aws-aroa": "AR" + "OA" + _UPPER_DIGITS,
    "github-ghp": "gh" + "p_" + _ALPHA + "abcdefghij",
    "github-gho": "gh" + "o_" + _ALPHA + "abcdefghij",
    "github-ghu": "gh" + "u_" + _ALPHA + "abcdefghij",
    "github-ghs": "gh" + "s_" + _ALPHA + "abcdefghij",
    "github-ghr": "gh" + "r_" + _ALPHA + "abcdefghij",
    "github-pat": "github" + "_pat_" + _ALPHA + "abcdefghij",
    "slack-xoxb": "xo" + "xb-" + "123456789012-abcdef",
    "slack-xoxp": "xo" + "xp-" + "123456789012-abcdef",
    "slack-xoxa": "xo" + "xa-" + "123456789012-abcdef",
    "slack-xoxr": "xo" + "xr-" + "123456789012-abcdef",
    "google": "AI" + "za" + _ALPHA + "abcdefghi",
    "openai-proj": "sk" + "-proj-" + _ALPHA,
    "anthropic": "sk" + "-ant-" + _ALPHA,
    "openai-plain": "sk" + "-" + _ALPHA + "abcdefghij",
    "gitlab": "gl" + "pat-" + _ALPHA[:20],
    "npm": "np" + "m_" + _ALPHA + "abcdefghij",
    "hugging-face": "h" + "f_" + _ALPHA + "abcd",
}

NEAR_MISSES: dict[str, str] = {
    "stripe-short": "sk_" + "live_" + "abc",
    "stripe-unknown-mode": "sk_" + "dev_" + _ALPHA,
    "aws-short": "AK" + "IA" + "ABCDEFGH0123",
    "aws-lowercase": "ak" + "ia" + _ALPHA[:16],
    "github-short": "gh" + "p_" + "abcdefghij",
    "slack-short": "xo" + "xb-" + "123",
    "google-short": "AI" + "za" + "abcdefghij",
    "openai-short": "sk" + "-" + "abcdefgh",
    "openai-word-ending-sk": "ri" + "sk-" + _ALPHA + "abcdefghij",
    "gitlab-short": "gl" + "pat-" + "abc",
    "npm-short": "np" + "m_" + "abcdefghij",
    "hugging-face-short": "h" + "f_" + "abcdefghij",
}


@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
def test_every_family_is_masked_where_the_text_puts_it(secret: str) -> None:
    assert redact_blob_for_display(f"a {secret} b", None, None) == "a [REDACTED] b"


@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
def test_every_family_is_masked_in_a_path_three_ways(secret: str) -> None:
    mid = redact_url_for_display(f"/keys/{secret}.json", None)
    rest = redact_url_for_display(f"/x;note={secret}", None)
    encoded = redact_url_for_display("/k/" + secret.replace("_", "%5F"), None)
    assert mid == "/keys/[REDACTED].json"
    assert rest == "/x;note=[REDACTED]"
    assert secret not in encoded
    assert "[REDACTED]" in encoded


def test_a_key_before_a_dash_suffix_is_masked() -> None:
    secret = FAMILIES["aws-akia"]
    assert redact_url_for_display(f"/k/{secret}-backup", None) == "/k/[REDACTED]-backup"


@pytest.mark.parametrize("text", NEAR_MISSES.values(), ids=NEAR_MISSES.keys())
def test_a_near_miss_is_shown(text: str) -> None:
    assert redact_blob_for_display(text, None, None) == text
    assert redact_url_for_display(f"/files/{text}", None) == f"/files/{text}"


@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
def test_a_query_value_with_an_ordinary_name_is_masked(secret: str) -> None:
    shown = redact_url_for_display(f"/s?q={secret}&page=2#{secret}", None)
    assert secret not in shown
    assert shown.startswith("/s?q=[REDACTED]&page=2#")


@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
def test_a_header_or_blob_preview_is_masked(secret: str) -> None:
    for shown in (
        redact_header_value_for_display(f"probe {secret}", None, None),
        redact_blob_for_display(f'{{"note": "{secret}"}}', None, None),
        redact_blob_for_display(f"note={secret}&n=1", None, None),
        redact_endpoint_for_display(f"/a/{secret}", None, None),
    ):
        assert secret not in shown
        assert "[REDACTED]" in shown


@pytest.mark.asyncio
@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
async def test_the_agent_event_endpoint_is_masked(secret: str) -> None:
    agent = AsyncMock()
    request = MockGuardRequest(path=f"/files/{secret}")
    await send_agent_event(agent, "e", "203.0.113.9", "a", "r", request=request)
    assert agent.send_event.call_args[0][0].endpoint == "/files/[REDACTED]"


@pytest.fixture
def records(caplog: pytest.LogCaptureFixture) -> Callable[[], list[str]]:
    caplog.set_level(logging.DEBUG)
    return lambda: [r.getMessage() for r in caplog.records]


@pytest.mark.asyncio
@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
async def test_a_flagged_path_logs_no_credential_and_is_still_flagged(
    secret: str, records: Callable[[], list[str]]
) -> None:
    sus_patterns_handler.configure(SecurityConfig())
    request = MagicMock()
    request.url_path = f"/files/{secret}/<script>alert(1)</script>"
    request.url_full_path = request.url_path
    request.url_scheme = "http"
    request.query_params = {}
    request.headers = {"user-agent": "probe"}
    request.client_host = "203.0.113.9"
    request.method = "GET"
    request.body = AsyncMock(return_value=b"")
    result = await detect_penetration_attempt(request)
    assert result.is_threat is True
    assert not [m for m in records() if secret in m]
    assert secret not in str(result.trigger_info)


@pytest.mark.parametrize(
    "unit",
    ["sk-" + "a" * 31 + "!", "AKIA" + "A" * 15 + "!", "xox" + "b-" + "1" * 9 + "!"],
)
def test_the_scan_is_linear_on_text_built_to_nearly_match(unit: str) -> None:
    started = time.perf_counter()
    mask_credential_runs(unit * (1_000_000 // len(unit)))
    assert time.perf_counter() - started < 2.0


@pytest.mark.asyncio
@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
async def test_the_detector_still_reads_the_unmasked_path(
    secret: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    sus_patterns_handler.configure(SecurityConfig())
    spy = AsyncMock(wraps=sus_patterns_handler.detect)
    monkeypatch.setattr(SusPatternsManager, "detect", spy)
    request = MockGuardRequest(path=f"/files/{secret}/x")
    await detect_penetration_attempt(request)
    assert f"/files/{secret}/x" in [c.kwargs["content"] for c in spy.call_args_list]


@pytest.mark.asyncio
@pytest.mark.parametrize("secret", FAMILIES.values(), ids=FAMILIES.keys())
async def test_the_pipeline_error_records_carry_the_masked_path(
    secret: str, caplog: pytest.LogCaptureFixture
) -> None:
    pipeline = SecurityCheckPipeline([], config=SecurityConfig(fail_secure=False))
    request = MockGuardRequest(path=f"/files/{secret}")
    with caplog.at_level(logging.ERROR):
        await pipeline._handle_rebuild_error(request, ValueError("x"))
    assert [r.__dict__["path"] for r in caplog.records] == ["/files/[REDACTED]"]
    check = MagicMock()
    check.check_name = "c"
    assert pipeline._log_extra(check, request)["path"] == "/files/[REDACTED]"


def test_a_double_encoded_credential_in_a_path_segment_is_masked() -> None:
    secret = FAMILIES["stripe-sk-live"].replace("_", "%255F")
    assert redact_url_for_display(f"/k/{secret}", None) == "/k/[REDACTED]"
