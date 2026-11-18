import random
from array import array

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
