"""A JSON-escaped URL host followed by a query marker stays flagged in every
context (6.1112 a): the host validator once rejected it after a backslash."""

from collections.abc import Iterator

import pytest

from guard_core.handlers.suspatterns_handler import SusPatternsManager
from guard_core.models import SecurityConfig

CONTEXTS = ("query_param", "request_body", "url_path", "header")


@pytest.fixture(scope="module")
def default_manager() -> Iterator[SusPatternsManager]:
    saved = SusPatternsManager._instance, SusPatternsManager._config
    SusPatternsManager._instance = None
    SusPatternsManager._config = None
    yield SusPatternsManager(SecurityConfig())
    SusPatternsManager._instance, SusPatternsManager._config = saved


@pytest.mark.asyncio
@pytest.mark.parametrize("context", CONTEXTS)
@pytest.mark.parametrize(
    "text",
    ["http:\\/\\/169.254.169.254?a", "http:\\/\\/169.254.169.254/a"],
)
async def test_json_escaped_metadata_host_is_flagged(
    default_manager: SusPatternsManager, context: str, text: str
) -> None:
    result = await default_manager.detect(
        content=text, ip_address="203.0.113.9", context=context
    )
    assert result["is_threat"] is True
