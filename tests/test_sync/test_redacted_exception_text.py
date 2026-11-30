import logging

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import sensitive_names
from guard_core.sync._utils.detection_scan import logger as detection_logger
from guard_core.sync.handlers.ratelimit_handler import _by_ip_logger

_ALPHA = "abcdefghijklmnopqrstuvwxyz"
CREDENTIAL = "sk_" + "live_" + _ALPHA
EMAIL = "jane.doe" + "@" + "example.test"
PASSWORD = "S3cret" + "Pass"
URL = "redis://default:" + PASSWORD + "@cache." + "example.test:6379/0"
SHAPED = f"cannot reach {URL} as {EMAIL} with token {CREDENTIAL}"
SECRETS = (CREDENTIAL, EMAIL, PASSWORD)


def test_the_text_of_an_exception_is_masked_with_the_default_names() -> None:
    shown = sensitive_names.redacted_exception_text(ValueError(SHAPED))
    assert all(secret not in shown for secret in SECRETS)
    assert shown.startswith("cannot reach ")


def test_the_config_sensitive_names_apply_when_the_site_has_a_config() -> None:
    config = SyncSecurityConfig(log_sensitive_params=frozenset({"zzkey"}))
    error = ValueError("bad zzkey=abc123 here")
    with_config = sensitive_names.redacted_exception_text(error, config)
    without_config = sensitive_names.redacted_exception_text(error)
    assert "abc123" not in with_config
    assert "abc123" in without_config


def test_an_exception_text_with_no_shape_is_unchanged() -> None:
    error = ConnectionError("the upstream said no")
    assert sensitive_names.redacted_exception_text(error) == "the upstream said no"


def _raised() -> ValueError:
    try:
        raise ValueError(SHAPED)
    except ValueError as error:
        return error


@pytest.mark.parametrize(
    "logger", [detection_logger, _by_ip_logger], ids=["guard_core", "ratelimit"]
)
def test_a_traceback_keeps_its_frames_and_loses_the_shapes(
    logger: logging.Logger, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.ERROR, logger=logger.name):
        try:
            raise ValueError(SHAPED)
        except ValueError:
            logger.exception("the step failed")
    (record,) = [r for r in caplog.records if r.getMessage() == "the step failed"]
    written = logging.Formatter().format(record)
    assert "Traceback (most recent call last)" in written
    assert "raise ValueError(SHAPED)" in written
    assert "ValueError: cannot reach " in written
    assert all(secret not in written for secret in SECRETS)
    assert "[REDACTED]" in written


def test_the_exception_object_of_the_record_is_left_as_it_was(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR, logger=detection_logger.name):
        try:
            raise ValueError(SHAPED)
        except ValueError:
            detection_logger.exception("the step failed")
    (record,) = [r for r in caplog.records if r.getMessage() == "the step failed"]
    assert record.exc_info is not None
    assert str(record.exc_info[1]) == SHAPED


def test_a_record_with_no_exception_is_passed_untouched(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR, logger=detection_logger.name):
        detection_logger.error("plain line")
    (record,) = [r for r in caplog.records if r.getMessage() == "plain line"]
    assert record.exc_info is None
    assert record.exc_text is None
