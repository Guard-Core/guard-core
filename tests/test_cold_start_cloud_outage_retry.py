from ipaddress import ip_network
from unittest.mock import AsyncMock, patch

from guard_core.core.checks.factory import build_default_pipeline
from guard_core.core.checks.pipeline import SecurityCheckPipeline
from guard_core.decorators import SecurityDecorator
from guard_core.handlers import _retry_cadence
from guard_core.handlers.cloud_handler import cloud_handler
from guard_core.models import SecurityConfig
from tests.conftest import MockGuardRequest
from tests.test_cold_start_unknown_data import _Clock, _Fixed
from tests.test_core.conftest import build_middleware

AWS_NETWORK = ip_network("198.51.100.0/24")
AWS_CLIENT = "198.51.100.7"


async def _status(pipeline: SecurityCheckPipeline) -> int | None:
    request = MockGuardRequest(path="/x", client_host=AWS_CLIENT, headers={})
    response = await pipeline.execute(request)
    return None if response is None else response.status_code


async def test_a_cloud_outage_ends_by_itself_when_the_source_returns() -> None:
    config = SecurityConfig(
        enable_redis=False,
        block_cloud_providers={"AWS"},
        ban_on_hostile_signals=False,
    )
    middleware = build_middleware(config, SecurityDecorator(config))

    async def adapter_refresh() -> None:
        await cloud_handler.refresh({"AWS"})

    middleware.refresh_cloud_ip_ranges = adapter_refresh
    pipeline = build_default_pipeline(middleware)
    fetch = AsyncMock(side_effect=OSError("range url unreachable"))
    clock = _Clock()

    with (
        patch("guard_core.handlers.cloud_handler._fetch_provider_ranges", fetch),
        patch("guard_core.handlers.cloud_handler.time", clock),
        patch.object(cloud_handler, "_FIRST_FETCH_GRACE_SECONDS", -1.0),
        patch.object(cloud_handler, "_empty_ranges_warned_at", {}),
        patch.object(_retry_cadence, "_RANDOM", _Fixed(1)),
    ):
        await cloud_handler.refresh({"AWS"})
        refused = await _status(pipeline)
        fetch.side_effect = None
        fetch.return_value = ({AWS_NETWORK}, {})
        clock.now += 40
        too_early = await _status(pipeline)
        clock.now += 40
        await _status(pipeline)
        task = cloud_handler._refresh_task
        assert task is not None, "no refresh was started"
        await task
        recovered = await _status(pipeline)

    assert refused == 500
    assert too_early == 500
    assert fetch.await_count == 2
    assert recovered == 403
