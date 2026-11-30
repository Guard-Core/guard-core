import json
from collections.abc import Mapping
from urllib.parse import urlencode

import pytest

from guard_core._utils.exclusion_paths import _compile_exclusion_paths, _path_segments
from guard_core.handlers.suspatterns_handler import sus_patterns_handler
from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest

SCRIPT = "<script>alert(1)</script>"
SENSITIVE_FILE = ".env"

_Excluded = set[str] | dict[str, set[str]]


@pytest.fixture(autouse=True)
def _force_enhanced_detection_singleton() -> None:
    sus_patterns_handler.configure(SecurityConfig())


def _json(body: object) -> MockGuardRequest:
    raw = body if isinstance(body, str) else json.dumps(body)
    return _body("application/json", raw.encode())


def _form(**fields: str) -> MockGuardRequest:
    return _body("application/x-www-form-urlencoded", urlencode(fields).encode())


def _body(content_type: str, body: bytes) -> MockGuardRequest:
    return MockGuardRequest(
        path="/api",
        method="POST",
        headers={"content-type": content_type, "content-length": str(len(body))},
        body_content=body,
    )


async def _flagged(
    request: MockGuardRequest, excluded: _Excluded, **options: object
) -> bool:
    config = SecurityConfig(
        enable_redis=False,
        rate_limit=10_000_000,
        excluded_detection_body_fields=excluded,
        **options,
    )
    return (await detect_penetration_attempt(request, config)).is_threat


async def test_pin1_a_bare_name_wrapped_in_any_object_is_scanned() -> None:
    assert await _flagged(_json({"sig": SCRIPT}), {"sig"}) is False
    assert await _flagged(_json({"anything": {"sig": SCRIPT}}), {"sig"}) is True
    assert await _flagged(_json({"a": {"b": {"c": {"sig": SCRIPT}}}}), {"sig"}) is True
    assert await _flagged(_json({"a": [{"sig": SCRIPT}]}), {"sig"}) is True
    assert await _flagged(_json([{"sig": SCRIPT}]), {"sig"}) is True


async def test_pin2_a_dotted_path_names_exactly_that_field() -> None:
    assert await _flagged(_json({"proof": {"sig": SCRIPT}}), {"proof.sig"}) is False
    assert await _flagged(_json({"other": {"sig": SCRIPT}}), {"proof.sig"}) is True
    assert await _flagged(_json({"sig": SCRIPT}), {"proof.sig"}) is True
    assert (
        await _flagged(_json({"proof": {"x": {"sig": SCRIPT}}}), {"proof.sig"}) is True
    )
    assert await _flagged(_json({"proof": {"sig": "ok", "x": SCRIPT}}), {"proof.sig"})


async def test_pin3_an_array_edge_crosses_every_element() -> None:
    both = {"proofs": [{"sig": SCRIPT}, {"sig": SCRIPT}]}
    assert await _flagged(_json(both), {"proofs[].sig"}) is False
    assert await _flagged(_json({"proofs": [{"x": SCRIPT}]}), {"proofs[].sig"}) is True
    assert await _flagged(_json({"proofs": {"sig": SCRIPT}}), {"proofs[].sig"}) is True
    assert await _flagged(_json({"other": [{"sig": SCRIPT}]}), {"proofs[].sig"}) is True
    assert await _flagged(_json([{"sig": SCRIPT}]), {"[].sig"}) is False
    nested = {"a": [[{"sig": SCRIPT}]]}
    assert await _flagged(_json(nested), {"a[][].sig"}) is False
    assert await _flagged(_json(nested), {"a[].sig"}) is True


async def test_pin4_a_key_holding_a_dot_is_written_in_brackets() -> None:
    dotted_key = {"a.b": SCRIPT}
    nested = {"a": {"b": SCRIPT}}
    assert await _flagged(_json(dotted_key), {'["a.b"]'}) is False
    assert await _flagged(_json(nested), {'["a.b"]'}) is True
    assert await _flagged(_json(nested), {"a.b"}) is False
    assert await _flagged(_json(dotted_key), {"a.b"}) is True
    inside = {"p": {"a.b": SCRIPT}}
    assert await _flagged(_json(inside), {'p["a.b"]'}) is False
    assert await _flagged(_json(inside), {'p.["a.b"]'}) is False
    assert await _flagged(_json({"a.b": SCRIPT, "p": SCRIPT}), {'["a.b"]'}) is True


async def test_a_key_holding_a_bracket_is_matched_literally() -> None:
    assert await _flagged(_json({"proof[sig]": SCRIPT}), {"proof[sig]"}) is False
    assert await _flagged(_json({"proof": {"sig": SCRIPT}}), {"proof[sig]"}) is True


async def test_pin5_each_segment_is_matched_case_insensitively() -> None:
    assert await _flagged(_json({"sig": SCRIPT}), {"SIG"}) is False
    assert await _flagged(_json({"SiG": SCRIPT}), {"sig"}) is False
    assert await _flagged(_json({"proof": {"sig": SCRIPT}}), {"Proof.Sig"}) is False
    assert await _flagged(_json({"PROOF": {"SIG": SCRIPT}}), {"proof.sig"}) is False
    assert await _flagged(_json({"proof": {"sig": SCRIPT}}), {'["Proof"].SIG'}) is False


async def test_pin6_a_category_skip_covers_its_own_path_only() -> None:
    skip = {"comment": {"xss"}}
    assert await _flagged(_json({"comment": SCRIPT}), skip) is False
    assert await _flagged(_json({"x": {"comment": SCRIPT}}), skip) is True
    assert await _flagged(_json({"comment": SENSITIVE_FILE}), skip) is True
    nested = {"post": {"comment": SCRIPT}}
    assert await _flagged(_json(nested), {"post.comment": {"xss"}}) is False
    assert await _flagged(_json({"comment": SCRIPT}), {"post.comment": {"xss"}}) is True
    listed = {"posts": [{"comment": SCRIPT}, {"comment": SCRIPT}]}
    assert await _flagged(_json(listed), {"posts[].comment": {"xss"}}) is False
    mixed = {"posts": [{"comment": SCRIPT}], "comment": SCRIPT}
    assert await _flagged(_json(mixed), {"posts[].comment": {"xss"}}) is True


async def test_pin6_a_skip_on_an_array_path_covers_its_elements() -> None:
    skip = {"notes[]": {"xss"}}
    assert await _flagged(_json({"notes": [SCRIPT, SCRIPT]}), skip) is False
    assert await _flagged(_json({"notes": [SENSITIVE_FILE]}), skip) is True
    assert await _flagged(_json({"other": [SCRIPT]}), skip) is True


async def test_a_skip_scanned_clean_does_not_clear_the_same_text_elsewhere() -> None:
    skip = {"comment": {"xss"}}
    body = {"comment": "<b>x</b>", "x": {"comment": SCRIPT}}
    assert await _flagged(_json(body), skip) is True
    assert await _flagged(_json({"comment": SCRIPT, "y": SCRIPT}), skip) is True


async def test_pin7_a_json_inside_a_string_is_scanned_in_full() -> None:
    embedded = json.dumps({"sig": SCRIPT})
    assert await _flagged(_json({"sig": embedded}), {"sig"}) is False
    assert await _flagged(_json({"note": embedded}), {"sig"}) is True
    assert await _flagged(_json({"note": embedded}), {"note.sig"}) is True
    assert await _flagged(_json({"note": embedded}), {"note"}) is False
    skip = {"sig": {"xss"}}
    assert await _flagged(_json({"note": embedded}), skip) is True


async def test_pin7_a_subtree_past_the_depth_cap_is_scanned_in_full() -> None:
    deep = {"a": {"b": {"c": {"sig": SCRIPT}}}}
    capped = {"detection_max_json_depth": 2}
    assert await _flagged(_json(deep), {"a.b.c.sig"}) is False
    assert await _flagged(_json(deep), {"a.b.c.sig"}, **capped) is True


def _every_pair(*pairs: tuple[str, object]) -> str:
    # json.dumps of a dict would drop a repeated key, so the pairs are joined by hand
    return "{" + ",".join(f"{json.dumps(k)}:{json.dumps(v)}" for k, v in pairs) + "}"


async def test_pin8_a_repeated_key_is_scanned_as_the_parsed_object() -> None:
    raw = _every_pair(("sig", "ok"), ("sig", SCRIPT), ("n", SCRIPT))
    assert await _flagged(_json(raw), {"sig"}) is True
    only_sig = _every_pair(("sig", "ok"), ("sig", SCRIPT))
    assert await _flagged(_json(only_sig), {"sig"}) is False
    other = _every_pair(("sig", SCRIPT), ("sig", "ok"))
    assert await _flagged(_json(other), {"sig"}) is False
    wrapped = '{"w":' + only_sig + "}"
    assert await _flagged(_json(wrapped), {"sig"}) is True


async def test_an_escaped_payload_follows_the_same_paths() -> None:
    escaped = "\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"
    top = f'{{"sig":"{escaped}"}}'
    wrapped = f'{{"anything":{{"sig":"{escaped}"}}}}'
    assert await _flagged(_json(top), {"sig"}) is False
    assert await _flagged(_json(wrapped), {"sig"}) is True
    assert await _flagged(_json(wrapped), {"anything.sig"}) is False
    assert await _flagged(_json(top), {"anything.sig"}) is True
    listed = f'{{"proofs":[{{"sig":"{escaped}"}}]}}'
    assert await _flagged(_json(listed), {"proofs[].sig"}) is False
    assert await _flagged(_json(listed), {"proofs.sig"}) is True


async def test_pin10_an_excluded_object_or_array_skips_its_whole_subtree() -> None:
    proof = {"proof": {"sig": SCRIPT, "deep": {"x": [SCRIPT]}}}
    assert await _flagged(_json(proof), {"proof"}) is False
    assert await _flagged(_json({"other": proof}), {"proof"}) is True
    proofs = {"proofs": [{"sig": SCRIPT}, SCRIPT, [SCRIPT]]}
    assert await _flagged(_json(proofs), {"proofs[]"}) is False
    assert await _flagged(
        _json({"proofs": proofs["proofs"], "n": SCRIPT}), {"proofs[]"}
    )
    assert await _flagged(_json(proofs), {"proofs"}) is False


async def test_a_key_text_of_an_excluded_path_is_not_scanned_either() -> None:
    body = {"proof": {"$where": SCRIPT}}
    assert await _flagged(_json(body), {"proof.$where"}) is False
    assert await _flagged(_json({"x": body}), {"proof.$where"}) is True


async def test_form_and_multipart_names_stay_matched_as_presented() -> None:
    assert await _flagged(_form(sig=SCRIPT), {"sig"}) is False
    assert await _flagged(_form(**{"proof[sig]": SCRIPT}), {"proof[sig]"}) is False
    assert await _flagged(_form(**{"proof[sig]": SCRIPT}), {"sig"}) is True
    assert await _flagged(_form(**{"proof.sig": SCRIPT}), {"proof.sig"}) is False
    part = (
        '--B0\r\nContent-Disposition: form-data; name="proof[sig]"\r\n\r\n'
        f"{SCRIPT}\r\n--B0--\r\n"
    )
    request = _body("multipart/form-data; boundary=B0", part.encode())
    assert await _flagged(request, {"proof[sig]"}) is False
    assert await _flagged(request, {"sig"}) is True


async def test_a_route_exclusion_replaces_the_global_one_by_path() -> None:
    config = SecurityConfig(
        enable_redis=False,
        rate_limit=10_000_000,
        excluded_detection_body_fields={"sig"},
    )
    request = _json({"proof": {"sig": SCRIPT}})
    assert (await detect_penetration_attempt(request, config)).is_threat is True


@pytest.mark.parametrize(
    ("path", "segments"),
    [
        ("sig", ["sig"]),
        ("Proof.Sig", ["proof", "sig"]),
        ("proofs[].sig", ["proofs", None, "sig"]),
        ("[].sig", [None, "sig"]),
        ("a[][]", ["a", None, None]),
        ('["a.b"]', ["a.b"]),
        ('p["a.b"].c', ["p", "a.b", "c"]),
        ('["a\\"b"]', ['a"b']),
        ('["a.b', ['["a', "b"]),
        ("proof[sig]", ["proof[sig]"]),
        ("a..b", ["a", "b"]),
        ('[""]', [""]),
        (".", ["."]),
        ("", [""]),
    ],
)
def test_path_segments(path: str, segments: list[str | None]) -> None:
    assert _path_segments(path) == segments


def test_the_trie_is_none_without_a_path_and_shared_for_the_same_paths() -> None:
    assert _compile_exclusion_paths(set(), {}) is None
    skips: Mapping[str, frozenset[str]] = {"a.b": frozenset({"xss"})}
    first = _compile_exclusion_paths({"sig"}, skips)
    assert first is _compile_exclusion_paths({"sig"}, dict(skips))
    assert first is not None
    assert first.children["sig"].excluded
    assert first.children["a"].children["b"].skips == frozenset({"xss"})
    assert first.children["a"].children["b"].without_skips().skips is None
