import ipaddress
from typing import Any
from unittest.mock import MagicMock, patch

from guard_core.models import SyncSecurityConfig
from guard_core.sync.core.initialization.handler_initializer import HandlerInitializer
from guard_core.sync.decorators import SecurityDecorator
from guard_core.sync.handlers.cloud_handler import cloud_handler
from guard_core.sync.protocols.agent_protocol import SyncAgentHandlerProtocol
from tests.bounded_threads import assert_task_finished
from tests.test_sync.test_core.conftest import build_route_pipeline, send_request

AWS_RANGE = ipaddress.ip_network("198.51.100.0/24")
GCP_RANGE = ipaddress.ip_network("203.0.113.0/24")
CLIENT = "198.51.100.77"


def _config(**settings: object) -> SyncSecurityConfig:
    defaults: dict[str, Any] = {
        "enable_redis": False,
        "enable_penetration_detection": False,
        "enable_rate_limiting": False,
        "lazy_init": False,
    }
    return SyncSecurityConfig(**{**defaults, **settings})


def _initializer(
    config: SyncSecurityConfig,
    decorator: SecurityDecorator,
    agent_handler: SyncAgentHandlerProtocol | None = None,
) -> HandlerInitializer:
    return HandlerInitializer(
        config=config, guard_decorator=decorator, agent_handler=agent_handler
    )


def test_a_route_only_block_clouds_loads_its_ranges_and_blocks() -> None:
    config = _config()
    pipeline, middleware, route_id = build_route_pipeline(
        config, lambda d: d.block_clouds(["AWS"])
    )

    with patch(
        "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
        new=MagicMock(return_value={AWS_RANGE}),
    ) as fetch_aws:
        _initializer(config, middleware.guard_decorator).initialize_redis_handlers()
        response = send_request(pipeline, route_id, ip=CLIENT)

    fetch_aws.assert_called_once()
    assert response is not None
    assert response.status_code == 403
    assert response.body == b"Cloud provider IP not allowed"


def test_route_and_global_providers_are_all_loaded() -> None:
    config = _config(block_cloud_providers={"GCP"})
    _, middleware, _ = build_route_pipeline(config, lambda d: d.block_clouds(["AWS"]))

    with (
        patch(
            "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
            new=MagicMock(return_value={AWS_RANGE}),
        ) as fetch_aws,
        patch(
            "guard_core.sync.handlers.cloud_handler.fetch_gcp_ip_ranges",
            new=MagicMock(return_value=({GCP_RANGE}, {})),
        ) as fetch_gcp,
    ):
        _initializer(config, middleware.guard_decorator).initialize_redis_handlers()

    fetch_aws.assert_called_once()
    fetch_gcp.assert_called_once()


def test_no_cloud_setting_loads_nothing() -> None:
    config = _config()
    _, middleware, _ = build_route_pipeline(
        config, lambda d: d.require_ip(whitelist=["10.0.0.0/8"])
    )

    with patch(
        "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges", new=MagicMock()
    ) as fetch_aws:
        _initializer(config, middleware.guard_decorator).initialize_redis_handlers()

    fetch_aws.assert_not_called()


def test_a_route_only_block_clouds_attaches_the_agent() -> None:
    config = _config()
    _, middleware, _ = build_route_pipeline(config, lambda d: d.block_clouds(["AWS"]))
    agent = MagicMock()

    _initializer(
        config, middleware.guard_decorator, agent_handler=agent
    ).initialize_agent_for_handlers()

    assert cloud_handler.agent_handler is agent


def test_the_first_request_refresh_loads_route_only_providers() -> None:
    config = _config(lazy_init=True)
    pipeline, middleware, route_id = build_route_pipeline(
        config, lambda d: d.block_clouds(["AWS"])
    )
    middleware.last_cloud_ip_refresh = 0
    middleware.refresh_cloud_ip_ranges = MagicMock()

    with patch(
        "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
        new=MagicMock(return_value={AWS_RANGE}),
    ) as fetch_aws:
        send_request(pipeline, route_id, ip=CLIENT)
        task = cloud_handler._refresh_task
        assert task is not None
        task.join(timeout=5)
        assert not task.is_alive(), task.name
        assert_task_finished(task, 5)
        second = send_request(pipeline, route_id, ip=CLIENT)

    fetch_aws.assert_called_once()
    assert second is not None
    assert second.status_code == 403


def test_the_adapter_refresh_is_kept_when_only_global_providers_are_used() -> None:
    config = _config(lazy_init=True, block_cloud_providers={"AWS"})
    pipeline, middleware, route_id = build_route_pipeline(
        config, lambda d: d.max_request_size(10**6)
    )
    middleware.last_cloud_ip_refresh = 0
    middleware.refresh_cloud_ip_ranges = MagicMock()

    with patch(
        "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
        new=MagicMock(return_value={AWS_RANGE}),
    ) as fetch_aws:
        send_request(pipeline, route_id, ip="203.0.113.50")
        task = cloud_handler._refresh_task
        assert task is not None
        task.join(timeout=5)
        assert not task.is_alive(), task.name
        assert_task_finished(task, 5)

    middleware.refresh_cloud_ip_ranges.assert_called_once()
    fetch_aws.assert_not_called()


def _union_pipeline() -> tuple[Any, Any, str]:
    config = _config(block_cloud_providers={"AWS"})
    pipeline, middleware, route_id = build_route_pipeline(
        config, lambda d: d.block_clouds(["GCP"])
    )
    with (
        patch(
            "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
            new=MagicMock(return_value={AWS_RANGE}),
        ),
        patch(
            "guard_core.sync.handlers.cloud_handler.fetch_gcp_ip_ranges",
            new=MagicMock(return_value=({GCP_RANGE}, {})),
        ),
    ):
        _initializer(config, middleware.guard_decorator).initialize_redis_handlers()
    return pipeline, middleware, route_id


def test_a_route_block_clouds_adds_to_the_global_providers() -> None:
    pipeline, _, route_id = _union_pipeline()

    aws = send_request(pipeline, route_id, ip="198.51.100.9")
    gcp = send_request(pipeline, route_id, ip="203.0.113.9")
    other = send_request(pipeline, route_id, ip="192.0.2.9")

    assert aws is not None and aws.status_code == 403
    assert gcp is not None and gcp.status_code == 403
    assert other is None


def test_a_route_without_block_clouds_keeps_the_global_providers() -> None:
    config = _config(block_cloud_providers={"AWS"})
    pipeline, middleware, route_id = build_route_pipeline(
        config, lambda d: d.max_request_size(10**6)
    )
    with patch(
        "guard_core.sync.handlers.cloud_handler.fetch_aws_ip_ranges",
        new=MagicMock(return_value={AWS_RANGE}),
    ):
        _initializer(config, middleware.guard_decorator).initialize_redis_handlers()

    aws = send_request(pipeline, route_id, ip="198.51.100.9")
    other = send_request(pipeline, route_id, ip="203.0.113.9")

    assert aws is not None and aws.status_code == 403
    assert other is None
