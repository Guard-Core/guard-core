import concurrent.futures

from guard_core._utils.access_control import is_user_agent_allowed
from guard_core.detection_engine.compiler import PatternCompiler
from guard_core.handlers.suspatterns_handler import (
    SusPatternsManager,
)
from guard_core.models import SecurityConfig


async def test_blocked_user_agent_patterns_are_planned_once_per_pattern_set() -> None:
    from guard_core._utils.user_agent_plan import plan_set_of

    patterns = ["badbot", "evilcrawler"]
    config = SecurityConfig(blocked_user_agents=patterns)

    for _ in range(5):
        assert await is_user_agent_allowed("Mozilla/5.0", config)
    assert not await is_user_agent_allowed("a BADBOT crawler", config)

    assert plan_set_of(patterns) is plan_set_of(list(patterns))


async def test_adding_a_pattern_compiles_it_once_for_validation_and_storage(
    sus_patterns_manager_with_detection: SusPatternsManager,
) -> None:
    manager = sus_patterns_manager_with_detection
    compiler = manager._detection_state.compiler
    assert compiler is not None
    before = compiler.get_cache_stats()

    assert await manager.add_pattern(r"wiring-added-\d+", custom=True)

    after = compiler.get_cache_stats()
    assert after["misses"] - before["misses"] == 1
    assert after["hits"] - before["hits"] == 1


def test_compile_pattern_sync_serves_a_repeat_from_the_cache() -> None:
    compiler = PatternCompiler()

    first = compiler.compile_pattern_sync("sync-cached")
    second = compiler.compile_pattern_sync("sync-cached")

    assert first is second
    stats = compiler.get_cache_stats()
    assert (stats["hits"], stats["misses"], stats["size"]) == (1, 1, 1)


async def test_the_sync_and_async_compile_paths_share_one_entry() -> None:
    compiler = PatternCompiler()

    from_sync = compiler.compile_pattern_sync("shared-entry")
    from_async = await compiler.compile_pattern("shared-entry")

    assert from_sync is from_async
    assert compiler.get_cache_stats()["size"] == 1


def test_threads_compiling_together_keep_the_counters_exact() -> None:
    compiler = PatternCompiler(max_cache_size=8)
    patterns = [f"thread-{index}" for index in range(8)]

    def compile_all() -> None:
        for _ in range(200):
            for pattern in patterns:
                compiler.compile_pattern_sync(pattern)

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for future in [pool.submit(compile_all) for _ in range(4)]:
            future.result()

    stats = compiler.get_cache_stats()
    assert stats["misses"] == 8
    assert stats["hits"] == 4 * 200 * 8 - 8
    assert stats["size"] == 8
    assert stats["evictions"] == 0


def test_a_pattern_set_is_compiled_once_and_every_repeat_counts_a_hit_per_pattern() -> (
    None
):
    compiler = PatternCompiler()
    patterns = ["set-alpha", "set-beta", "set-gamma"]

    first = compiler.compile_pattern_set_sync(patterns)
    second = compiler.compile_pattern_set_sync(list(patterns))

    assert second is first
    assert [pattern for pattern, _ in first] == patterns
    stats = compiler.get_cache_stats()
    assert (stats["hits"], stats["misses"]) == (3, 3)


async def test_clearing_the_cache_drops_the_pattern_sets_and_the_bound_holds() -> None:
    compiler = PatternCompiler(max_cache_size=1)

    first = compiler.compile_pattern_set_sync(["bound-a"])
    compiler.compile_pattern_set_sync(["bound-b"])
    assert len(compiler._compiled_sets) == 1
    assert compiler.compile_pattern_set_sync(["bound-a"]) is not first

    await compiler.clear_cache()
    assert not compiler._compiled_sets
