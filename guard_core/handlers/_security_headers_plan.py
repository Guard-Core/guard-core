from collections.abc import Iterable


class HeaderPlan(tuple[tuple[str, str, bool], ...]):
    """The merge plan, with its names and lowered names read once instead of per
    response: a response holding none of the lowered names takes every header."""

    lowered: frozenset[str]
    names: tuple[str, ...]

    def __new__(cls, entries: Iterable[tuple[str, str, bool]]) -> "HeaderPlan":
        plan = super().__new__(cls, entries)
        plan.lowered = frozenset(entry[1] for entry in plan)
        plan.names = tuple(entry[0] for entry in plan)
        return plan
