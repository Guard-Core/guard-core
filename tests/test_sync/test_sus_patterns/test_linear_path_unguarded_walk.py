import random
from array import array

import pytest

from guard_core.sync.handlers import _suspatterns_linear_path as linear_path


def _walked_one_step_at_a_time(text: str, start: int) -> list[int]:
    path = array("i")
    position = start
    while position != -1:
        path.append(position)
        step = linear_path._STEP(text, position)
        position = -1 if step is None else step.end()
    return list(path)


def test_the_listed_walk_visits_the_positions_the_stepwise_walk_visits() -> None:
    rng = random.Random(1244)
    alphabet = "ab.-~%/\\ _x?"
    for _ in range(30000):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 30)))
        start = rng.randint(0, len(text))
        assert list(linear_path.unguarded_path(text, start)) == (
            _walked_one_step_at_a_time(text, start)
        )


def test_the_listed_walk_of_a_long_chain_ends_at_the_chain_end() -> None:
    text = "../private/" * 1000 + " tail"
    path = linear_path.unguarded_path(text, 0)
    assert path[-1] == len(text) - len(" tail")
    assert len(path) == 2001


def test_a_step_search_never_runs_on_to_an_open_segment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A search over a run that ends in a segment without a separator retries every
    start of the segment over the whole run (quadratic on a body of `a`): the search
    region must end right after a separator, and must not exist without one."""
    real = linear_path._EVERY_STEP
    regions: list[tuple[str, int, int]] = []

    def recording(text: str, pos: int, endpos: int) -> object:
        regions.append((text, pos, endpos))
        return real(text, pos, endpos)

    monkeypatch.setattr(linear_path, "_EVERY_STEP", recording)
    for body in ("a" * 5000, "ab-" * 2000, "a." * 2000, "%2f" * 2000, "1.1.1.1." * 800):
        assert list(linear_path.unguarded_path(body, 0)) == [0]
    for body in ("a/" * 500 + "a" * 5000, "a/b//c/" + "x" * 5000, "a\\" + "b" * 5000):
        linear_path.unguarded_path(body, 0)
    assert regions
    for text, _pos, endpos in regions:
        assert text[endpos - 1] in "/\\"
