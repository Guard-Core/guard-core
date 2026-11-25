"""Generate the blocked_user_agents corpus suite (accept, refuse with its kind,
verdict and over_length). The expected values come from the reference engine's own
parser and plan, never by hand; the runner replays them the same way.

A header travels as a JSON string (code points) and as the hex of the octets the
engine measured, so a port that counts characters or UTF-16 units is caught by the
512 and 513 octet cases: U+1F600 is 1 code point, 2 UTF-16 units and 4 octets.

Run: uv run python specs/fixtures/tools/generate_user_agent_cases.py
"""

from __future__ import annotations

import json
from pathlib import Path

from spec_version import SPEC_VERSION

from guard_core import __version__ as engine_version
from guard_core._utils.user_agent_plan import (
    plan_set_of,
    refusal_of,
    user_agent_octets,
    user_agent_verdict,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CASES_DIR = REPO_ROOT / "specs" / "fixtures" / "cases"

ACCEPT_PATTERNS = [
    "curl",
    r"bot/\d{1,3}\.\d{1,3}",
    r"^curl/",
    "bot$",
    r"a[^&]*&b$",
    r"/search\?q=[^&]*(<|%3[cC])",
    r"/search\?.*(<|%3[cC])",
    r"\x41bc",
    r"bot\Z",
    "^a|b$",
    "(?is)a.*b",
    "àbot/1",
    "x.{2}y",
    "[àé]bot",
    "^[à-ÿ]{2}",
    "[^é]x",
    "[€-₿]x",
    "[€-₿]",
    r"(a+)+$",
    "a+b",
    r"(a|b)(c|d)",
    r"a(?=b)",
    r"\bbot\b",
    r"(a)\1",
    r"(?m)a",
    r"(?i:a)b",
    r"\w{0,8}\w{0,8}\w{0,8}\w{0,8}\w{0,8}!",
    r"a{9}",
    ".*",
    "a.*" * 7,
    "a.*" * 1200,
    "^",
    "$",
    r"\A",
    r"\Z",
    "^|$",
    "^.*",
    ".*$",
    "^$",
    "bot.*z{1,3}",
    "bot.*x{2,4}",
    "^bot.*z{1,2}",
    "bot.*z{0,3}",
    "[ab]{1,2}",
]

# patterns that match every user agent: refused with this reason, kept off the wire
# (a case carries only `accepted` and `kind`, which every port replays)
MATCH_EVERY_USER_AGENT = ["^", "$", r"\A", r"\Z", "^|$", "^.*", ".*$"]
MATCH_EVERY_USER_AGENT_REASON = "a pattern that matches every user agent"

VERDICTS = [
    ("kube/[0-9]", "Kube/1.0"),
    ("bi", "BİT/1"),
    ("àbot", "Àbot/1"),
    ("àbot", "àbot/1"),
    ("àbot/1", "àbot/1 €"),
    (r"\x41bc", "ABC"),
    (r"bot\Z", "bot"),
    ("^a|b$", "axyz"),
    ("^-$", "-"),
    ("^-$", "-" * 2000),
    ("^$", ""),
    ("^curl/", "curl/8" + "x" * 8000),
    ("a[^&]*&b$", "a&bc"),
    ("a[^&]*&b$", "a&b"),
    (r"/search\?q=[^&]*&debug=1", "/search?q=x&debug=1"),
    ("a.b", "aéb €"),
    ("x.{2}y", "x€€y"),
    ("x[^&]{2}y", "x€€y"),
    ("a[^&]*€$", "a€"),
    ("a[^&]*€$", "a€b"),
    ("a.*b", "a\rb"),
    ("a.*b", "a\x85b"),
    ("a.*b", "a\nb"),
    ("(?s)a.*b", "a\nb"),
    ("bot$", "bot\n"),
    ("[àé]bot", "àbot/1"),
    ("[àé]bot", "àbot/1 €"),
    ("[^é]x", "éx"),
    ("[^é]x", "€x"),
    ("^[à-ÿ]{2}", "àÿ"),
    ("^[à-ÿ]{2}", "àÿ€"),
    ("^[€-₿]$", "₿"),
    ("a[^€]*b", "a€b"),
    ("curl|wget", "WGET/1.2"),
    ("badbot", "a" * 512),
    ("badbot", "a" * 513),
    ("badbot", "a" * 506 + "badbot"),
    ("badbot", "é" * 512),
    ("badbot", "é" * 513),
    ("badbot", "é" * 255 + "€"),
    ("badbot", "€" * 170),
    ("badbot", "€" * 171),
    ("badbot", "\U0001f600" * 128),
    ("badbot", "\U0001f600" * 129),
    ("badbot", "€" * 512),
    ("badbot", "\U0001f600" * 127 + "badbot"),
    ("bot.*z{1,3}", "bot/1 zz"),
    ("bot.*z{1,3}", "bot/1 z"),
    ("bot.*z{1,3}", "bot/1"),
    ("bot.*x{2,4}", "bot/1 xx"),
    ("bot.*x{2,4}", "bot/1 xxxxx"),
    ("bot.*x{2,4}", "bot/1 x"),
    ("^bot.*z{1,2}", "bot/1 z"),
    ("^bot.*z{1,2}", "a bot/1 z"),
    ("^bot.*z{1,2}", "bot/1"),
]


def accept_case(index: int, pattern: str) -> dict:
    refused = refusal_of(pattern)
    return {
        "id": f"ua_accept_{index:02d}",
        "input": {"op": "accept", "pattern": pattern},
        "expected": {
            "accepted": refused is None,
            "kind": None if refused is None else refused.kind,
        },
    }


def evaluate(pattern: str, header: str) -> dict:
    octets, _ = user_agent_octets(header)
    verdict = user_agent_verdict(plan_set_of([pattern]), header)
    over = verdict is not None and verdict.over_length is not None
    return {
        "blocked": verdict is not None,
        "kind": "blocked_user_agents.over_length" if over else None,
        "octets": len(octets),
    }


def verdict_case(index: int, pattern: str, header: str) -> dict:
    octets, _ = user_agent_octets(header)
    return {
        "id": f"ua_verdict_{index:02d}",
        "input": {
            "op": "verdict",
            "pattern": pattern,
            "header": header,
            "header_octets_hex": octets.hex(),
        },
        "expected": evaluate(pattern, header),
    }


def check_the_every_user_agent_reason() -> None:
    for pattern in MATCH_EVERY_USER_AGENT:
        refused = refusal_of(pattern)
        if refused is None or refused.reason != MATCH_EVERY_USER_AGENT_REASON:
            raise SystemExit(f"{pattern!r} is not refused as matching every agent")


def build_cases() -> list[dict]:
    check_the_every_user_agent_reason()
    cases = [accept_case(i, p) for i, p in enumerate(ACCEPT_PATTERNS)]
    cases += [verdict_case(i, p, h) for i, (p, h) in enumerate(VERDICTS)]
    return cases


def main() -> None:
    cases = build_cases()
    suite = {
        "suite": "blocked_user_agents",
        "kind": "user_agent",
        "spec_version": SPEC_VERSION,
        "engine_version": engine_version,
        "cases": cases,
    }
    out = CASES_DIR / "blocked_user_agents.json"
    out.write_text(json.dumps(suite, indent=1) + "\n", encoding="utf-8")
    index_path = CASES_DIR / "index.json"
    index = json.loads(index_path.read_text(encoding="utf-8"))
    index["suites"]["blocked_user_agents"] = {
        "case_count": len(cases),
        "kind": "user_agent",
        "consumers": ["python", "go", "php", "ts", "rust", "jvm"],
    }
    index_path.write_text(json.dumps(index, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(cases)} cases) and its registration in {index_path}")


if __name__ == "__main__":
    main()
