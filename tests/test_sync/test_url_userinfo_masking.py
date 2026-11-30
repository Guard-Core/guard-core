import time

import pytest

from guard_core.sync._utils import sensitive_names
from guard_core.sync._utils.request_logging import (
    redact_blob_for_display,
    redact_url_for_display,
)

PASSWORD = "S3cret" + "Pass"
REDIS_URL = "redis://default:" + PASSWORD + "@cache.example.test:6379/0"
LIMIT_SECONDS = 1.0
SIZE = 65536


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (REDIS_URL, "redis://default:[REDACTED]@cache.example.test:6379/0"),
        ("next=https://u:p@x", "next=https://u:[REDACTED]@x"),
        ("redis://:" + PASSWORD + "@h", "redis://:[REDACTED]@h"),
        ("https://example.test/a/b", "https://example.test/a/b"),
        ("https://user@example.test/a", "https://user@example.test/a"),
    ],
)
def test_a_url_password_is_masked_and_the_rest_of_the_url_stays(
    text: str, masked: str
) -> None:
    assert sensitive_names.mask_url_userinfo(text) == masked


def test_the_shared_mask_hides_a_url_password_in_an_error_text_and_a_query() -> None:
    error = f"Error 111 connecting to {REDIS_URL}. Connection refused."
    assert PASSWORD not in redact_blob_for_display(error, None, None)
    query = redact_url_for_display("/login?next=https://u:" + PASSWORD + "@x", None)
    assert PASSWORD not in query
    assert sensitive_names.mask_text_shapes(error).endswith("/0. Connection refused.")


@pytest.mark.parametrize(
    "text",
    [
        "://" * (SIZE // 3),
        "://a:" * (SIZE // 5) + "@",
        "://" + "a" * SIZE + "@",
        ("://" + "a" * 500) * (SIZE // 503) + "@",
        "://" + ":" * SIZE + "@",
        "://" + "@" * SIZE,
    ],
    ids=[
        "scheme-separators",
        "scheme-and-at",
        "one-long-user-part",
        "authority-sized-blocks",
        "only-colons",
        "only-at-signs",
    ],
)
def test_the_userinfo_mask_is_linear_on_text_built_to_stall_a_plain_search(
    text: str,
) -> None:
    started = time.perf_counter()
    sensitive_names.mask_text_shapes(text)
    redact_blob_for_display(text, None, None)
    assert time.perf_counter() - started < LIMIT_SECONDS


def test_a_text_without_a_scheme_separator_comes_back_unchanged() -> None:
    assert sensitive_names.mask_url_userinfo("a:b@c") == "a:b@c"


_PASS = "P!ss#w0rd$Xyz"
_AT_IN_USER = "smtp://me%40mail.example.test:" + _PASS + "@smtp.example.test:587"
_AT_IN_USER_LITERAL = "smtp://me@mail.example.test:P!ss#w0rd@host"


@pytest.mark.parametrize("url", [_AT_IN_USER, _AT_IN_USER_LITERAL])
def test_an_at_sign_in_the_user_does_not_leave_the_password_behind(url: str) -> None:
    for shown in (
        sensitive_names.mask_text_shapes(url),
        redact_blob_for_display(url, None, None),
        redact_blob_for_display(f"error: {url}.", None, None),
    ):
        assert "P!ss" not in shown
        assert "P%21ss" not in shown
        assert "w0rd" not in shown
        assert shown.count("[REDACTED]") >= 1
    assert sensitive_names.mask_url_userinfo(_AT_IN_USER_LITERAL) == (
        "smtp://me@mail.example.test:[REDACTED]@host"
    )


_GITHUB = "gh" + "p_" + "a" * 36


@pytest.mark.parametrize(
    ("url", "masked"),
    [
        (REDIS_URL, "redis://default:[REDACTED]@cache.example.test:6379/0"),
        (f"https://user:{_GITHUB}@host", "https://user:[REDACTED]@host"),
        (
            "postgresql://svc:p%23ss!w0rd@db.example.test/x",
            "postgresql://svc:[REDACTED]@db.example.test/x",
        ),
        ("amqp://guest:s3cr3t!@rabbit", "amqp://guest:[REDACTED]@rabbit"),
    ],
    ids=["redis", "github-token", "postgres-encoded", "amqp"],
)
def test_the_ordinary_url_passwords_are_masked_as_before(url: str, masked: str) -> None:
    assert sensitive_names.mask_url_userinfo(url) == masked
    assert sensitive_names.mask_text_shapes(url) == masked


def test_a_url_with_no_password_and_a_later_at_sign_stays() -> None:
    assert sensitive_names.mask_url_userinfo("https://example.test/a@b:c") == (
        "https://example.test/a@b:c"
    )
    assert sensitive_names.mask_url_userinfo("https://user@example.test/a") == (
        "https://user@example.test/a"
    )
