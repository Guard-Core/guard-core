from collections.abc import Collection
from ipaddress import ip_network
from unittest.mock import MagicMock, Mock, patch

import pytest

from guard_core.exceptions import CloudRangesUnknownError
from guard_core.models import SyncSecurityConfig
from guard_core.sync.core.checks.implementations.cloud_provider import (
    CloudProviderCheck,
)
from guard_core.sync.handlers.cloud_handler import CloudManager

_CLIENT = "10.1.2.3"
_LOG_ACTIVITY = (
    "guard_core.sync.core.checks.implementations.cloud_provider.log_activity"
)


class _TwoParameterManager(CloudManager):
    """A host's manager that overrides ``is_cloud_ip`` with v4.4.0's shape."""

    def is_cloud_ip(self, ip: str, providers: Collection[str] = ("AWS",)) -> bool:
        return ip == _CLIENT and "AWS" in providers


def _check_over(manager: CloudManager) -> tuple[CloudProviderCheck, Mock]:
    config = SyncSecurityConfig(
        enable_redis=False, enable_agent=False, block_cloud_providers={"AWS"}
    )
    middleware = Mock()
    middleware.config = config
    middleware.event_bus.send_cloud_detection_events = MagicMock()
    middleware.event_bus.send_middleware_event = MagicMock()
    middleware.create_error_response = MagicMock(return_value=Mock(status_code=403))
    middleware.route_resolver.should_bypass_check = Mock(return_value=False)
    middleware.route_resolver.get_cloud_providers_to_check = Mock(return_value={"AWS"})
    manager.ip_ranges["AWS"] = {ip_network("203.0.113.0/24")}
    check = CloudProviderCheck(middleware)
    check.cloud_handler = manager
    return check, middleware


def _request() -> Mock:
    request = Mock()
    request.state.client_ip = _CLIENT
    request.state.route_config = None
    request.state.is_whitelisted = False
    request.state.is_exempt = False
    return request


def test_a_subclass_with_two_parameters_still_blocks_with_its_event() -> None:
    check, middleware = _check_over(_TwoParameterManager._fresh())

    with patch(_LOG_ACTIVITY):
        response = check.check(_request())

    assert response is not None
    assert response.status_code == 403
    middleware.event_bus.send_cloud_detection_events.assert_called_once()


def test_a_two_argument_callable_on_the_instance_still_blocks_with_its_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    manager = CloudManager._fresh()
    calls: list[tuple[str, Collection[str]]] = []

    def every_ip_is_cloud(ip: str, providers: Collection[str]) -> bool:
        calls.append((ip, providers))
        return True

    monkeypatch.setattr(manager, "is_cloud_ip", every_ip_is_cloud)
    check, middleware = _check_over(manager)

    with patch(_LOG_ACTIVITY):
        response = check.check(_request())

    assert response is not None
    assert response.status_code == 403
    assert [call[0] for call in calls] == [_CLIENT]
    middleware.event_bus.send_cloud_detection_events.assert_called_once()


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now


def _check_of_the_app(
    manager: CloudManager, config: SyncSecurityConfig
) -> CloudProviderCheck:
    middleware = Mock()
    middleware.config = config
    middleware.route_resolver.should_bypass_check = Mock(return_value=False)
    middleware.route_resolver.get_cloud_providers_to_check = Mock(return_value={"AWS"})
    check = CloudProviderCheck(middleware)
    check.cloud_handler = manager
    return check


def test_the_check_gives_the_grace_the_config_of_its_own_app() -> None:
    """Two apps share one manager with no ranges: A first needs them at t, B at
    t + 100. A's grace is over when B's is not, and a request to B follows B's."""
    manager = CloudManager._fresh()
    first_app = SyncSecurityConfig(enable_redis=False, block_cloud_providers={"AWS"})
    second_app = SyncSecurityConfig(enable_redis=False, block_cloud_providers={"AWS"})
    first_check = _check_of_the_app(manager, first_app)
    second_check = _check_of_the_app(manager, second_app)
    clock = _Clock()

    with patch("guard_core.sync.handlers.cloud_handler.time", clock):
        assert first_check.check(_request()) is None
        clock.now += 100
        assert second_check.check(_request()) is None
        clock.now += 29
        assert second_check.check(_request()) is None
        clock.now += 2
        with pytest.raises(CloudRangesUnknownError):
            second_check.check(_request())
