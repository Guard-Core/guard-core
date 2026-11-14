from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock, MagicMock

from guard_core.core.checks.factory import build_default_pipeline
from guard_core.decorators import SecurityDecorator, get_route_id
from guard_core.handlers._behavior_throttle import ThrottleCheck
from guard_core.handlers.behavior_handler import BehaviorRule
from guard_core.models import SecurityConfig
from guard_core.testing import (
    capture_post_decoration_state,
    restore_post_decoration_state,
)
from tests.conftest import MockGuardRequest
from tests.test_core.conftest import build_middleware

BLOCKED_IP = "203.0.113.5"
NOW = 1_000_000.0


def _config() -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        enable_penetration_detection=False,
        enable_rate_limiting=False,
    )


def _decorated(
    decorator: SecurityDecorator, name: str, *rules: Callable[..., Any]
) -> Callable[..., Any]:
    def endpoint() -> str:
        return "ok"

    endpoint.__module__ = "post_decoration_harness"
    endpoint.__qualname__ = name
    decorated: Callable[..., Any] = endpoint
    for rule in reversed(rules):
        decorated = rule(decorated)
    return decorated


async def _status(decorator: SecurityDecorator, route_id: str, ip: str) -> int | None:
    middleware = build_middleware(decorator.config, decorator)
    request = MockGuardRequest(path="/x", client_host=ip, headers={})
    request.state.guard_route_id = route_id
    response = await build_default_pipeline(middleware).execute(request)
    return None if response is None else response.status_code


def _import_time_decorator() -> tuple[SecurityDecorator, str]:
    decorator = SecurityDecorator(_config())
    guarded = _decorated(
        decorator, "guarded", decorator.require_ip(blacklist=[BLOCKED_IP])
    )
    return decorator, get_route_id(guarded)


async def test_the_restored_decorator_still_enforces_the_rules_it_had() -> None:
    decorator, route_id = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    assert await _status(decorator, route_id, BLOCKED_IP) == 403

    restore_post_decoration_state(decorator, state)

    assert await _status(decorator, route_id, BLOCKED_IP) == 403
    assert await _status(decorator, route_id, "203.0.113.9") is None


async def test_a_rule_changed_after_the_capture_is_back_as_it_was() -> None:
    decorator, route_id = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    route_config = decorator._route_configs[route_id]
    route_config.ip_blacklist = []
    route_config.blocked_user_agents.append("sqlmap")
    assert await _status(decorator, route_id, BLOCKED_IP) is None

    restore_post_decoration_state(decorator, state)

    assert decorator._route_configs[route_id] is route_config
    assert route_config.ip_blacklist == [BLOCKED_IP]
    assert route_config.blocked_user_agents == []
    assert await _status(decorator, route_id, BLOCKED_IP) == 403


async def test_routes_decorated_after_the_capture_are_gone_and_their_ids_free() -> None:
    decorator, route_id = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    still_alive = _decorated(decorator, "added_by_a_test", decorator.require_https())
    added = get_route_id(still_alive)
    assert added in decorator._route_configs

    restore_post_decoration_state(decorator, state)

    assert set(decorator._route_configs) == {route_id}
    assert set(decorator._route_id_owner) == {route_id}
    again = _decorated(decorator, "added_by_a_test", decorator.require_https())
    assert get_route_id(again) == added


def test_restoring_marks_the_route_table_as_changed() -> None:
    decorator, _ = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    before = decorator.route_config_revision

    restore_post_decoration_state(decorator, state)

    assert decorator.route_config_revision > before


async def test_what_requests_added_to_the_behavior_tracker_is_cleared() -> None:
    decorator, _ = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    tracker = decorator.behavior_tracker
    usage = BehaviorRule(rule_type="usage", threshold=99, window=60)
    throttle = BehaviorRule(
        rule_type="usage", threshold=1, window=3600, action="throttle"
    )
    await tracker.track_endpoint_usage("/ep", BLOCKED_IP, usage)
    check = ThrottleCheck(throttle, "/ep", True, 1)
    for step in range(2):
        await tracker.check_throttle(BLOCKED_IP, [check], NOW + step, False)
    assert tracker.usage_counts and tracker._trip_markers

    restore_post_decoration_state(decorator, state)

    assert not tracker.usage_counts
    assert not tracker.return_patterns
    assert not tracker._trip_markers
    assert tracker.get_recent_event_count(BLOCKED_IP, 60) == 0
    again = await tracker.check_throttle(BLOCKED_IP, [check], NOW + 5, False)
    assert [t.first_of_episode for t in again] == []


async def test_a_second_test_app_on_the_decorator_starts_as_fresh() -> None:
    decorator, route_id = _import_time_decorator()
    state = capture_post_decoration_state(decorator)
    agent = MagicMock()
    agent.send_event = AsyncMock()
    await decorator.initialize_agent(agent, geo_ip_handler=MagicMock())
    await decorator.behavior_tracker.initialize_redis(MagicMock())
    decorator.behavior_tracker.bound_ban_manager = MagicMock()

    restore_post_decoration_state(decorator, state)

    tracker = decorator.behavior_tracker
    assert decorator.agent_handler is None
    assert decorator.geo_ip_handler is None
    assert tracker.agent_handler is None
    assert tracker.redis_handler is None
    assert tracker.bound_ban_manager is None
    assert await _status(decorator, route_id, BLOCKED_IP) == 403


async def test_the_state_can_be_restored_again_after_a_second_app() -> None:
    decorator, route_id = _import_time_decorator()
    state = capture_post_decoration_state(decorator)

    for name in ("first_app_route", "second_app_route"):
        _decorated(decorator, name, decorator.require_https())
        decorator._route_configs[route_id].ip_blacklist = []
        restore_post_decoration_state(decorator, state)
        assert set(decorator._route_configs) == {route_id}
        assert decorator._route_configs[route_id].ip_blacklist == [BLOCKED_IP]
        assert await _status(decorator, route_id, BLOCKED_IP) == 403


def test_a_route_id_another_decorator_still_holds_stays_reserved_after_a_restore() -> (
    None
):
    restored = SecurityDecorator(_config())
    other = SecurityDecorator(_config())
    state = capture_post_decoration_state(restored)

    def endpoint() -> str:
        return "ok"

    endpoint.__module__ = "post_decoration_harness"
    endpoint.__qualname__ = "shared_by_two_decorators"
    shared = other.require_https()(restored.require_https()(endpoint))
    route_id = get_route_id(shared)
    assert route_id in restored._route_configs
    assert route_id in other._route_configs

    restore_post_decoration_state(restored, state)

    assert route_id not in restored._route_configs
    assert route_id in other._route_configs
    del other._route_configs[route_id]
    twin = _decorated(
        SecurityDecorator(_config()),
        "shared_by_two_decorators",
        SecurityDecorator(_config()).require_https(),
    )
    assert get_route_id(twin) != route_id
