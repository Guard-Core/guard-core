"""Every candidate validator, measured on a body derived from its own row: the work
over 25,000 characters against 100,000 grows at most linearly. A validator the
harness cannot derive a body for is unmeasured, and unmeasured fails."""

import re
from collections.abc import Callable
from functools import partial

import pytest

from guard_core.sync.handlers._suspatterns_candidate_gates import (
    _CANDIDATE_REJECTION_VALIDATORS,
)
from tests.test_sus_patterns import validator_growth_harness as harness

# Validators outside the URL host and path classifier files that grow faster than the
# bound today (Cluster K, measured by this harness first and changed in no WP861
# round). The value is the ratchet: it may only go down.
ABOVE_LINEAR_OUTSIDE_THIS_WP = {"_pickle_global_candidate_is_injection": 6.0}

INSIDE_THIS_WP = (
    "URL_HOST",
    "secret_path_candidate_is_sensitive",
    "encoded_backslash_step_is_sensitive",
    "internal_host_boundary_is_a_url_host",
    "_legacy_ipv4_match_is_blocked",
)


def _name_of(validator: Callable[..., object]) -> str:
    """The function a validator stands for: a partial's function, a def's own name,
    or the names a lambda calls."""
    inner = validator
    while isinstance(inner, partial):
        inner = inner.func
    name: str = getattr(inner, "__name__", "<lambda>")
    if name != "<lambda>":
        return name
    return ",".join(inner.__code__.co_names) or name


VALIDATORS = list(enumerate(_CANDIDATE_REJECTION_VALIDATORS))


@pytest.mark.parametrize("index,entry", VALIDATORS, ids=[str(i) for i, _ in VALIDATORS])
def test_every_validator_has_a_derived_body_and_grows_at_most_linearly(
    index: int, entry: tuple[str, harness.Validator]
) -> None:
    source, validator = entry
    measured = harness.measure(source, validator)
    name = _name_of(validator)
    bound = ABOVE_LINEAR_OUTSIDE_THIS_WP.get(name, harness.MAX_GROWTH)
    assert measured.growth <= bound, (index, name, measured)


@pytest.mark.redos_timing
@pytest.mark.parametrize("index,entry", VALIDATORS, ids=[str(i) for i, _ in VALIDATORS])
def test_no_validator_takes_superlinear_cpu_time(
    index: int, entry: tuple[str, harness.Validator]
) -> None:
    source, validator = entry
    measured = harness.measure(source, validator)
    name = _name_of(validator)
    if name not in ABOVE_LINEAR_OUTSIDE_THIS_WP:
        assert not measured.superlinear, (index, name, measured)


@pytest.mark.parametrize("index,entry", VALIDATORS, ids=[str(i) for i, _ in VALIDATORS])
def test_a_derived_body_has_the_row_matches_validator_rejects_shape(
    index: int, entry: tuple[str, harness.Validator]
) -> None:
    source, validator = entry
    measured = harness.measure(source, validator)
    row = re.compile(source, harness.FLAGS)
    body = harness.body_of(measured.unit, harness.SMALL, row)
    matches = list(row.finditer(body)) or list(row.finditer(measured.unit))
    assert matches, (index, measured)
    if measured.rejected:
        assert not any(validator(found, measured.context) for found in matches)


def test_the_validators_that_must_reject_do() -> None:
    """The validators of the URL host and the secret path rows, and the numeric host
    row, have a body whose every candidate they reject."""
    rejecting = {
        _name_of(validator): harness.measure(source, validator).rejected
        for source, validator in _CANDIDATE_REJECTION_VALIDATORS
    }
    for name, rejected in rejecting.items():
        if any(inside in name for inside in INSIDE_THIS_WP):
            assert rejected, name


def test_a_validator_with_no_derived_body_fails_the_harness() -> None:
    def accepts_everything(match: re.Match[str], context: str) -> bool:
        return True

    with pytest.raises(harness.UnmeasuredValidator):
        harness.measure(r"zzz\d+qq", accepts_everything)


def _cost_of(validator: harness.Validator, size: int) -> harness.Cost:
    source = r"\d"
    row = re.compile(source, harness.FLAGS)
    return harness.validator_cost(
        source, validator, harness.body_of("1 ", size, row), "query_param"
    )


def _sliced_prefix(match: re.Match[str], context: str) -> bool:
    return match.string[: match.start() + 1].endswith("x")


def _whole_text_search(match: re.Match[str], context: str) -> bool:
    return re.search(r"x$", match.string) is not None


def _bounded(match: re.Match[str], context: str) -> bool:
    return match.string[max(0, match.start() - 64) : match.start() + 1] == "x"


@pytest.mark.redos_timing
@pytest.mark.parametrize("validator", [_sliced_prefix, _whole_text_search])
def test_a_quadratic_validator_is_caught(validator: harness.Validator) -> None:
    assert harness.is_superlinear(
        _cost_of(validator, 10_000), _cost_of(validator, 40_000)
    )


@pytest.mark.redos_timing
def test_a_bounded_validator_is_not_flagged() -> None:
    assert not harness.is_superlinear(
        _cost_of(_bounded, 10_000), _cost_of(_bounded, 40_000)
    )
