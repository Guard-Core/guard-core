import io
import logging
from collections.abc import Iterator
from contextlib import contextmanager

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


class _Unprintable(Exception):
    def __str__(self) -> str:
        raise RuntimeError("str failed")


class _InterruptedWhilePrinting(Exception):
    def __str__(self) -> str:
        raise KeyboardInterrupt


def test_an_exception_whose_str_raises_is_named_by_its_type() -> None:
    shown = sensitive_names.redacted_exception_text(_Unprintable("x"))
    assert shown == "<_Unprintable: unprintable>"


def test_an_unprintable_exception_is_named_by_its_type_with_a_config() -> None:
    config = SyncSecurityConfig()
    shown = sensitive_names.redacted_exception_text(_Unprintable("x"), config)
    assert shown == "<_Unprintable: unprintable>"


def test_an_unprintable_exception_does_not_replace_the_error_being_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR, logger=detection_logger.name):
        try:
            raise ConnectionError("original failure")
        except ConnectionError:
            try:
                raise _Unprintable("x")
            except _Unprintable as error:
                detection_logger.error(
                    f"step failed: {sensitive_names.redacted_exception_text(error)}"
                )
    assert caplog.messages[-1] == "step failed: <_Unprintable: unprintable>"


def test_a_signal_raised_while_printing_is_not_swallowed() -> None:
    with pytest.raises(KeyboardInterrupt):
        sensitive_names.redacted_exception_text(_InterruptedWhilePrinting())


class _FormatsExceptionInfoItself(logging.Formatter):
    """A structured JSON formatter or an error-tracker integration: it formats
    ``exc_info`` itself and never reads ``record.exc_text``."""

    def format(self, record: logging.LogRecord) -> str:
        assert record.exc_info is not None
        return self.formatException(record.exc_info)


@contextmanager
def _printed_through(formatter: logging.Formatter) -> Iterator[io.StringIO]:
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(formatter)
    previous = detection_logger.level
    detection_logger.addHandler(handler)
    detection_logger.setLevel(logging.ERROR)
    try:
        yield stream
    finally:
        detection_logger.removeHandler(handler)
        detection_logger.setLevel(previous)


def _log_the_failure() -> None:
    try:
        raise ValueError(SHAPED)
    except ValueError:
        detection_logger.exception("the step failed")


def test_a_standard_formatter_prints_the_traceback_masked() -> None:
    with _printed_through(logging.Formatter("%(message)s")) as stream:
        _log_the_failure()
    printed = stream.getvalue()
    assert "ValueError: cannot reach " in printed
    assert all(secret not in printed for secret in SECRETS)


def test_a_formatter_that_formats_exc_info_itself_gets_the_original_exception() -> None:
    """The stated limit: the record's message and ``exc_text`` are masked, the
    exception object is not. Masking ``exc_info`` itself would flip this pin and
    the sentence of the logging page together."""
    with _printed_through(_FormatsExceptionInfoItself("%(message)s")) as stream:
        _log_the_failure()
    printed = stream.getvalue()
    assert "ValueError: " + SHAPED in printed
    assert all(secret in printed for secret in SECRETS)
