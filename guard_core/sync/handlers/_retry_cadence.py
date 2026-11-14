import random

FIRST_RETRY_SECONDS = 60.0
MAX_RETRY_SECONDS = 300.0
JITTER_FRACTION = 0.25
_MAX_DOUBLINGS = 16

# an OS-seeded generator: workers started together must not draw the same jitter
_RANDOM = random.SystemRandom()


def retry_delay_seconds(failures: int, first: float = FIRST_RETRY_SECONDS) -> float:
    """Seconds to wait after the ``failures``-th failed load in a row (1 for the
    first): ``first``, then twice as long each time up to ``MAX_RETRY_SECONDS``,
    each multiplied by a random factor within ``JITTER_FRACTION`` of 1 so N workers
    or processes do not retry a third-party source in lockstep."""
    doublings = min(max(failures - 1, 0), _MAX_DOUBLINGS)
    delay = min(MAX_RETRY_SECONDS, first * (1 << doublings))
    return delay * _RANDOM.uniform(1 - JITTER_FRACTION, 1 + JITTER_FRACTION)


def describe_retry_cadence(first: float = FIRST_RETRY_SECONDS) -> str:
    return (
        f"retried on the first request {int(first)} s after a failed attempt, then "
        f"after twice as long each time up to {int(MAX_RETRY_SECONDS)} s, each delay "
        f"varied by up to {int(JITTER_FRACTION * 100)} percent so workers do not "
        "retry together"
    )
