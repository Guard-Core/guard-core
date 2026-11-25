from guard_core.handlers import ratelimit_handler
from guard_core.models import SecurityConfig


def test_this_file_leaves_a_fail_open_outage_open_on_the_process_wide_watch() -> None:
    ratelimit_handler._warn_redis_fail_open_in_memory_fallback(SecurityConfig())

    assert ratelimit_handler._rate_limit_outage.outages == 1
