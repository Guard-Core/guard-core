import logging
from collections.abc import Callable

import pytest

from guard_core.exceptions import BodyReadFailedError, GuardRedisError
from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import body_reader as body_reader_module
from guard_core.sync.handlers import ratelimit_handler
from guard_core.sync.handlers.suspatterns_handler import SusPatternsManager
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
PASSWORD = "S3cret" + "Pass"
URL = "redis://default:" + PASSWORD + "@cache." + "example.test:6379/0"
PLAIN = "the upstream said no"
SHAPED = f"cannot reach {URL} as {EMAIL} with token {CREDENTIAL}"

Path = Callable[[pytest.MonkeyPatch, pytest.LogCaptureFixture, str], list[str]]


def _detection_fallback(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    def fail(self: SusPatternsManager, *args: object, **kwargs: object) -> object:
        raise RuntimeError(text)

    monkeypatch.setattr(SusPatternsManager, "detect", fail)
    request = SyncMockGuardRequest(query_params={"q": "hello"})
    with caplog.at_level(logging.ERROR, logger="guard_core"):
        detect_penetration_attempt(request, SyncSecurityConfig())
    return [m for m in caplog.messages if "Enhanced detection failed" in m]


def _body_read_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    def fail(*args: object, **kwargs: object) -> bytes:
        raise BodyReadFailedError(text)

    monkeypatch.setattr(body_reader_module, "_read_capped_body_or_raise", fail)
    request = SyncMockGuardRequest(method="POST", body_content=b"x")
    with caplog.at_level(logging.WARNING, logger="guard_core"):
        body_reader_module._read_capped_body(request, SyncSecurityConfig())
    return [m for m in caplog.messages if "treated as unavailable" in m]


def _redis_operation_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, text: str
) -> list[str]:
    logger = logging.getLogger("guard_core.sync.handlers.ratelimit")
    with caplog.at_level(logging.ERROR, logger="guard_core"):
        with pytest.raises(GuardRedisError):
            ratelimit_handler._resolve_redis_rate_limit_failure(
                ConnectionError(text),
                False,
                logger,
                "Redis rate limit failed",
                SyncSecurityConfig(),
            )
    return [m for m in caplog.messages if "Redis rate limit failed" in m]


PATHS: dict[str, Path] = {
    "detection-fallback": _detection_fallback,
    "body-read-failure": _body_read_failure,
    "redis-operation-failure": _redis_operation_failure,
}


@pytest.mark.parametrize("path", list(PATHS))
def test_a_credential_an_email_and_a_url_password_are_masked(
    path: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    lines = PATHS[path](monkeypatch, caplog, SHAPED)
    assert lines
    for line in lines:
        assert CREDENTIAL not in line
        assert EMAIL not in line
        assert PASSWORD not in line
    assert any("[REDACTED]" in line for line in lines)


@pytest.mark.parametrize("path", list(PATHS))
def test_an_exception_text_with_no_shape_is_logged_as_written(
    path: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    lines = PATHS[path](monkeypatch, caplog, PLAIN)
    assert lines
    assert all(PLAIN in line and "[REDACTED]" not in line for line in lines)
