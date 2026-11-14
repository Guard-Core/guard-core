from collections.abc import Iterator

import pytest

from guard_core.core.checks.factory import build_default_pipeline
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.core.initialization.handler_initializer import HandlerInitializer
from guard_core.decorators import SecurityDecorator
from guard_core.handlers import cloud_handler as cloud_module
from guard_core.handlers.cloud_handler import cloud_handler_for
from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore
from guard_core.models import SecurityConfig
from guard_core.protocols.response_protocol import GuardResponse
from guard_core.testing import OfflineCloudIpStore
from tests.conftest import MockGuardRequest
from tests.test_core.conftest import build_middleware

CLIENT = "198.51.100.7"


@pytest.fixture(autouse=True)
def _default_manager_unserved() -> Iterator[None]:
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()
    yield
    cloud_module._APP_CLOUD_MANAGERS.forget_default()
    cloud_module.cloud_handler._store = InMemoryCloudIpStore()


def _config() -> SecurityConfig:
    return SecurityConfig(
        enable_redis=False,
        enable_agent=False,
        enable_dynamic_rules=False,
        lazy_init=False,
        ban_on_hostile_signals=False,
        enable_penetration_detection=False,
        rate_limit=10000,
        block_cloud_providers={"AWS"},
        cloud_ip_store=OfflineCloudIpStore(),
    )


async def _running_app(config: SecurityConfig) -> SecurityCheckPipeline:
    middleware = build_middleware(config, SecurityDecorator(config))
    pipeline = build_default_pipeline(middleware)
    await HandlerInitializer(config=config).initialize_redis_handlers()
    return pipeline


async def _request(pipeline: SecurityCheckPipeline) -> GuardResponse | None:
    return await pipeline.execute(MockGuardRequest(path="/x", client_host=CLIENT))


async def test_the_request_after_an_assignment_reads_the_new_store_and_is_blocked() -> (
    None
):
    config = _config()
    pipeline = await _running_app(config)
    assert await _request(pipeline) is None

    config.cloud_ip_store = OfflineCloudIpStore([f"{CLIENT}/32"])

    response = await _request(pipeline)
    assert response is not None
    assert response.status_code == 403


async def test_a_store_assigned_to_one_app_never_blocks_the_other_apps_clients() -> (
    None
):
    first, second = _config(), _config()
    first_pipeline = await _running_app(first)
    second_pipeline = await _running_app(second)
    assert await _request(second_pipeline) is None

    second.cloud_ip_store = OfflineCloudIpStore([f"{CLIENT}/32"])

    blocked = await _request(second_pipeline)
    assert blocked is not None
    assert blocked.status_code == 403
    assert await _request(first_pipeline) is None
    assert not cloud_handler_for(first).is_cloud_ip(CLIENT, {"AWS"})
