import contextlib
import itertools
import os

# Draw the entropy once at import and again in a forked child, never on the booking
# path. A pid would repeat across container replicas (small pids), so it would not
# pair lines across processes; three random bytes plus a per-process counter do.
_PREFIX = os.urandom(3).hex()
_COUNTER = itertools.count(1)


def next_outage_id() -> str:
    """``<prefix>-<n>``: unique per process, and per fork child by its own prefix."""
    return f"{_PREFIX}-{next(_COUNTER)}"


def _draw_a_new_prefix_in_the_child() -> None:
    global _PREFIX, _COUNTER
    _PREFIX = os.urandom(3).hex()
    _COUNTER = itertools.count(1)


with contextlib.suppress(AttributeError):
    os.register_at_fork(after_in_child=_draw_a_new_prefix_in_the_child)
