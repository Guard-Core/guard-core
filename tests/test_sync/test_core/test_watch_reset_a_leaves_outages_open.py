from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers import ratelimit_handler


def test_this_file_leaves_a_fail_open_outage_open_on_the_process_wide_watch() -> None:
    ratelimit_handler._warn_redis_fail_open_in_memory_fallback(SyncSecurityConfig())

    assert ratelimit_handler._rate_limit_outage.outages == 1
