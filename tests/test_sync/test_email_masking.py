import time
from collections.abc import Callable

import pytest

from guard_core.sync._utils import sensitive_names
from guard_core.sync._utils.request_logging import (
    redact_blob_for_display,
    redact_header_value_for_display,
    redact_url_for_display,
)

EMAIL = "jane.doe" + "@" + "example.test"
LIMIT_SECONDS = 1.0
SIZE = 65536


@pytest.mark.parametrize(
    ("text", "masked"),
    [
        (f"email={EMAIL}", "email=[REDACTED]"),
        (f"bad {EMAIL} here", "bad [REDACTED] here"),
        (f"a {EMAIL}, b {EMAIL}.", "a [REDACTED], b [REDACTED]."),
        (f"__proto__[{EMAIL}]", "__proto__[[REDACTED]]"),
        ("no address here", "no address here"),
        ("x@y", "x@y"),
        ("@@@", "@@@"),
    ],
)
def test_an_email_run_is_masked_and_the_text_around_it_stays(
    text: str, masked: str
) -> None:
    assert sensitive_names.mask_email_runs(text) == masked


@pytest.mark.parametrize(
    "shown",
    [redact_blob_for_display, redact_header_value_for_display],
    ids=["blob", "header"],
)
def test_the_shared_mask_hides_an_email_in_a_pair_and_in_free_text(
    shown: Callable[..., str],
) -> None:
    assert shown(f"email={EMAIL}", None, None) == "email=[REDACTED]"
    assert shown(f"cannot reach {EMAIL} now", None, None) == (
        "cannot reach [REDACTED] now"
    )


def test_the_shared_mask_hides_an_encoded_email_in_a_url() -> None:
    shown = redact_url_for_display(f"/a?to={EMAIL.replace('@', '%40')}", None)
    assert "example.test" not in shown
    assert redact_url_for_display(f"/a?to={EMAIL}", None) == "/a?to=[REDACTED]"


def _cases() -> dict[str, str]:
    return {
        "no-at": "a" * SIZE,
        "at-separated-by-letters": "a@" * (SIZE // 2),
        "one-long-local-part": "a" * SIZE + "@",
        "long-local-part-and-a-host": "a" * SIZE + "@x",
        "long-domain": "@" + "a" * SIZE,
        "every-local-part-at-its-cap": ("a" * 63 + "@") * (SIZE // 64),
        "dotted-labels": "a." * (SIZE // 2) + "@a.b",
    }


@pytest.mark.parametrize("name", list(_cases()))
def test_the_masks_are_linear_on_text_built_to_stall_a_plain_search(
    name: str,
) -> None:
    text = _cases()[name]
    started = time.perf_counter()
    sensitive_names.mask_text_shapes(text)
    redact_blob_for_display(text, None, None)
    assert time.perf_counter() - started < LIMIT_SECONDS


def test_a_text_without_an_at_sign_comes_back_as_the_same_object() -> None:
    text = "x" * 1000
    assert sensitive_names.mask_email_runs(text) is text
