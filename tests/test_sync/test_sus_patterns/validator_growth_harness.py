"""Behaviour growth harness for the candidate validators (not a test module).

For every validator in ``_CANDIDATE_REJECTION_VALIDATORS`` the harness derives a body
of N copies of a minimal candidate that the validator's own row matches and the
validator rejects (the 6.1232 shape: a clean body whose every candidate is rejected,
so the validator's cost is the whole cost). Where a row only matches a whole value
(``\\A``), a copy is a separate scan unit, so one copy is measured and the growth of
the loop over its matches is one. The candidates are the critics' bodies and each
family's own trigger forms. A validator with no derived body is unmeasured, and
unmeasured fails."""

import re
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from types import FrameType

from guard_core.sync.handlers._suspatterns_candidate_gates import (
    _CANDIDATE_REJECTION_VALIDATORS,
)

CONTEXTS = ("query_param", "request_body", "url_path", "header", "unknown")
FLAGS = re.IGNORECASE | re.MULTILINE
SMALL, LARGE = 6_250, 25_000
MAX_GROWTH = 4.4
MIN_MEASURABLE_SECONDS = 0.004
SLOWDOWN = 6

CRITIC_UNITS: tuple[str, ...] = (
    " 10.0.0.1?",
    " [ab]",
    " [::ffff:8.8.8.8]",
    " [fe80::1%25eth0]",
    " word",
    "../private/",
    "../x/secret/",
    "../a/",
    "../",
    "..%5c",
    "// ",
    "http: ",
    "//a",
    "a b ",
    "\n//a",
)
TRIGGER_UNITS: tuple[str, ...] = (
    "id_rsa ",
    "secret ",
    "x.crt ",
    "http:\\\\a ",
    "://2130706433/ ",
    "://0x7f.1/ ",
    "://8.8.8.8/ ",
    "*)(a=b) ",
    "*)(&(a=b)) ",
    "*)(uid=*)(|(a=b)) ",
    "(|(a=b)) ",
    ")(|(b=c)) ",
    "(& ",
    "(| ",
    "`ls` ",
    "`a b` ",
    "`a`b`c` ",
    "$(ls) ",
    "x$(a)b ",
    "${a} ",
    "{a,b} ",
    "a{b,c}d ",
    "a'b'c ",
    'a"b"c ',
    "x* ",
    "a?b ",
    "? ",
    "; ls ",
    "; cat a ",
    "a|b ",
    "cPickle ",
    "c__builtin__\neval\n",
    "/etc/passwd ",
    "/dev/null ",
    "/proc/self/environ ",
    "/tmp/a.php ",
    "/a.php~ ",
    "/a.ts ",
    "/a.ts?x ",
    "/a.map ",
    "/a.js ",
    "/a.asp ",
    "/a.jsp ",
    "/a.cgi ",
    "/a.inc ",
    "/b/c.php ",
    "/version ",
    "/system/logs ",
    "/wp-admin ",
    "/wp-content ",
    "/xmlrpc.php ",
    "/inicio.html ",
    "/readme.txt ",
    "/language ",
    "/management ",
    "/config ",
    "/.git/config ",
    "/.env ",
    "/backup.sql ",
    "/phpinfo.php ",
)
UNITS = CRITIC_UNITS + TRIGGER_UNITS

Validator = Callable[[re.Match[str], str], bool]

_Tracer = Callable[[FrameType, str, object], "_Tracer | None"]


def validators() -> list[tuple[str, Validator]]:
    return list(_CANDIDATE_REJECTION_VALIDATORS)


def _rejected_everywhere(row: re.Pattern[str], validator: Validator, body: str) -> str:
    """The context in which the validator rejects every match of the row, or ""."""
    matches = list(row.finditer(body))
    if not matches:
        return ""
    for context in CONTEXTS:
        try:
            if not any(validator(found, context) for found in matches):
                return context
        except ValueError:
            continue
    return ""


PADS = ("a/", "a")


def derive(
    source: str, validator: Validator, units: Sequence[str] = UNITS
) -> tuple[str, str, bool] | None:
    """``(unit, context, rejected)``: the first unit the row matches and the validator
    rejects, as three copies or, for a whole-value row, as the value a long padding
    leads up to; failing that, the first unit the row matches (``rejected`` False: a
    validator that needs an app route to reject)."""
    row = re.compile(source, FLAGS)
    matched_only: tuple[str, str, bool] | None = None
    for unit in units:
        for body in (unit * 3, *(pad * 3 + unit for pad in PADS)):
            context = _rejected_everywhere(row, validator, body)
            if context and _rejected_everywhere(
                row, validator, body_of(unit, SMALL, row)
            ):
                return unit, context, True
        if matched_only is None and row.search(unit * 3) or row.search(unit):
            matched_only = matched_only or (unit, "query_param", False)
    return matched_only


def body_of(unit: str, size: int, row: re.Pattern[str] | None = None) -> str:
    """N copies of the unit; for a whole-value row (the copies do not match), the
    unit behind a padding of that size."""
    repeated = unit * (size // len(unit))
    if row is None or row.search(repeated):
        return repeated
    for pad in PADS:
        padded = (pad * (size // len(pad)))[:size] + unit
        if row.search(padded):
            return padded
    return repeated


@dataclass(frozen=True)
class Cost:
    ops: int
    seconds: float


def validator_cost(source: str, validator: Validator, body: str, context: str) -> Cost:
    """What the validator costs over every match of its row in ``body``: Python
    opcodes, and CPU seconds (best of three), which is what shows a slice of the text
    before a match or a search of the whole text per match, one opcode each and as
    long as the body. The regex search that finds the matches is not counted."""
    matches = list(re.compile(source, FLAGS).finditer(body))
    ops = [0]

    def tracer(frame: FrameType, event: str, arg: object) -> "_Tracer | None":
        frame.f_trace_opcodes = True
        if event == "opcode":
            ops[0] += 1
        return tracer

    best = float("inf")
    for _ in range(3):
        began = time.process_time()
        try:
            for found in matches:
                validator(found, context)
        except ValueError:
            pass
        best = min(best, time.process_time() - began)
    sys.settrace(tracer)
    try:
        for found in matches:
            validator(found, context)
    except ValueError:
        pass
    finally:
        sys.settrace(None)
    return Cost(ops[0], best)


def is_superlinear(small: Cost, large: Cost) -> bool:
    """Opcodes more than 4.4 times, or, once the large run is measurable, CPU time
    more than six times the small run's (a linear validator is four, a quadratic one
    sixteen less the fixed cost per match)."""
    if large.ops > MAX_GROWTH * max(small.ops, 1):
        return True
    return large.seconds > MIN_MEASURABLE_SECONDS and large.seconds > SLOWDOWN * max(
        small.seconds, MIN_MEASURABLE_SECONDS / SLOWDOWN
    )


class UnmeasuredValidator(Exception):
    """No candidate of the harness matches the row: unmeasured counts as failing."""


@dataclass(frozen=True)
class Measurement:
    unit: str
    context: str
    rejected: bool
    growth: float
    small: Cost
    large: Cost

    @property
    def superlinear(self) -> bool:
        return is_superlinear(self.small, self.large)


def measure(source: str, validator: Validator) -> Measurement:
    derived = derive(source, validator)
    if derived is None:
        raise UnmeasuredValidator(source[:80])
    unit, context, rejected = derived
    row = re.compile(source, FLAGS)
    small = validator_cost(source, validator, body_of(unit, SMALL, row), context)
    large = validator_cost(source, validator, body_of(unit, LARGE, row), context)
    if not small.ops and not large.ops:
        # a whole-value row that no padding keeps matching: one value, one run
        small = large = validator_cost(source, validator, unit, context)
    return Measurement(
        unit, context, rejected, large.ops / max(small.ops, 1), small, large
    )
