import logging
from collections.abc import Awaitable, Callable

import pytest

from guard_core._utils import body_reader as body_reader_module
from guard_core.exceptions import BodyReadFailedError, GuardRedisError
from guard_core.handlers import ratelimit_handler
from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
PASSWORD = "S3cret" + "Pass"
URL = "redis://default:" + PASSWORD + "@cache." + "example.test:6379/0"
PLAIN = "the upstream said no"
SHAPED = f"cannot reach {URL} as {EMAIL} with token {CREDENTIAL}"

Path = Callable[
    [pytest.MonkeyPatch, pytest.LogCaptureFixture, str], Awaitable[list[str]]
]


async def _detection_fallback(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    async def fail(self: SusPatternsManager, *args: object, **kwargs: object) -> object:
        raise RuntimeError(text)

    monkeypatch.setattr(SusPatternsManager, "detect", fail)
    request = MockGuardRequest(query_params={"q": "hello"})
    with caplog.at_level(logging.ERROR, logger="guard_core"):
        await detect_penetration_attempt(request, SecurityConfig())
    return [m for m in caplog.messages if "Enhanced detection failed" in m]


async def _body_read_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    async def fail(*args: object, **kwargs: object) -> bytes:
        raise BodyReadFailedError(text)

    monkeypatch.setattr(body_reader_module, "_read_capped_body_or_raise", fail)
    request = MockGuardRequest(method="POST", body_content=b"x")
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        await body_reader_module._read_capped_body(request, SecurityConfig())
    return [m for m in caplog.messages if "treated as unavailable" in m]


async def _redis_operation_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    logger = logging.getLogger("guard_core.handlers.ratelimit")
    with caplog.at_level(logging.ERROR, logger="guard_core"):
        with pytest.raises(GuardRedisError):
            ratelimit_handler._resolve_redis_rate_limit_failure(
                ConnectionError(text),
                False,
                logger,
                "Redis rate limit failed",
                SecurityConfig(),
            )
    return [m for m in caplog.messages if "Redis rate limit failed" in m]


PATHS: dict[str, Path] = {
    "detection-fallback": _detection_fallback,
    "body-read-failure": _body_read_failure,
    "redis-operation-failure": _redis_operation_failure,
}


@pytest.mark.parametrize("path", list(PATHS))
async def test_a_credential_an_email_and_a_url_password_are_masked(
    path: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    lines = await PATHS[path](monkeypatch, caplog, SHAPED)
    assert lines
    for line in lines:
        assert CREDENTIAL not in line
        assert EMAIL not in line
        assert PASSWORD not in line
    assert any("[REDACTED]" in line for line in lines)


@pytest.mark.parametrize("path", list(PATHS))
async def test_an_exception_text_with_no_shape_is_logged_as_written(
    path: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    lines = await PATHS[path](monkeypatch, caplog, PLAIN)
    assert lines
    assert all(PLAIN in line and "[REDACTED]" not in line for line in lines)
