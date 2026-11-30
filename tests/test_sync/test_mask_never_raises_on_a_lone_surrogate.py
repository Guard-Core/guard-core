import random
from urllib.parse import quote

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils.request_logging import (
    redact_blob_for_display,
    redact_url_for_display,
)
from guard_core.sync._utils.sensitive_names import (
    mask_credential_runs,
    mask_name_shapes,
    mask_text_shapes,
)
from guard_core.sync.utils import detect_penetration_attempt
from tests.test_sync.conftest import SyncMockGuardRequest

LONE_SURROGATE = "\ud800"
ENCODED_EMAIL = "jane%40example.test"
ATTACK = "<script>alert(1)</script>"
PREFIX = "%@0.Z"


def _json_escape_body() -> bytes:
    text = '{"a": ["' + PREFIX + "\\ud800 " + ENCODED_EMAIL + " " + ATTACK + '"]}'
    return text.encode()


def _bodies() -> dict[str, tuple[bytes, str]]:
    raw = (PREFIX + LONE_SURROGATE + " " + ENCODED_EMAIL + " " + ATTACK).encode(
        "utf-8", "surrogatepass"
    )
    form = ("a=" + PREFIX + "%ED%A0%80 " + ENCODED_EMAIL + " " + ATTACK).encode()
    return {
        "text-plain-lone-surrogate": (raw, "text/plain"),
        "json-escape-of-a-lone-surrogate": (_json_escape_body(), "application/json"),
        "form-encoded-lone-surrogate": (form, "application/x-www-form-urlencoded"),
    }


@pytest.mark.parametrize("kind", list(_bodies()))
def test_a_lone_surrogate_next_to_an_email_and_an_attack_is_still_a_threat(
    kind: str,
) -> None:
    body, content_type = _bodies()[kind]
    request = SyncMockGuardRequest(
        method="POST",
        body_content=body,
        headers={"content-type": content_type, "content-length": str(len(body))},
    )
    result = detect_penetration_attempt(request, SyncSecurityConfig())
    assert result.is_threat is True


def test_the_shared_mask_raises_on_no_string() -> None:
    rng = random.Random(4585)
    alphabet = ["%", "@", ".", "Z", "0", "a", "9", ":", "/", "=", "&", "[", "]"]
    alphabet += ["\ud800", "\udc00", "\udfff", "\udc80", "%ED", "%A0", "%80", "é"]
    raised = 0
    for _ in range(20000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 24)))
        for mask in (mask_text_shapes, mask_credential_runs, mask_name_shapes):
            try:
                mask(text)
            except Exception:
                raised += 1
        try:
            redact_blob_for_display(text, None, None)
        except Exception:
            raised += 1
    assert raised == 0


def test_the_known_failing_string_is_masked_not_raised() -> None:
    assert isinstance(mask_text_shapes(PREFIX + LONE_SURROGATE), str)


def test_a_json_path_with_a_lone_surrogate_in_a_redacted_object_does_not_raise() -> (
    None
):
    url = "/x/" + quote('{"password":"hunter2","note":"\\ud800"}', safe="")
    shown = redact_url_for_display(url, None)
    assert "hunter2" not in shown
