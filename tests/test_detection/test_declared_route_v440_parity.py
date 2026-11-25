"""D-75 items 1, 5 and 6 (e) (row 6.1098): which of v4.4.0's flagged paths a literal
route clears.

v4.4.0 flags all fourteen paths below with no route knowledge. A script-extension
row and a named probe row (D-75 item 1) are cleared by a literal route that names the
extension or the name (``.py``, ``.php``, ``appsettings.json``). The other seven are
v4.4.0 rows for a file name that no list gates (a config file, an editor backup, a
backup suffix, a dot file, a source map): a literal route never clears them, so they
stay flagged as on v4.4.0 (D-74); a ``.map`` file is clean only when a static mount
serves it (D-80 item 2, pinned by the static file tests).
"""

import pytest

from guard_core.models import SecurityConfig
from guard_core.utils import detect_penetration_attempt
from tests.conftest import MockGuardRequest, declare_route

CATCH_ALL = "/{path:path}"

GATED_BY_A_LITERAL_ROUTE = [
    "/settings.py",
    "/local_settings.py",
    "/config.py",
    "/secrets.py",
    "/main.py",
    "/wp-config.php",
    "/appsettings.json",
]

FLAGGED_WITH_A_LITERAL_ROUTE_AS_ON_V440 = [
    "/config.env",
    "/app.js.map",
    "/backup.sql~",
    "/index.php~",
    "/.npmrc",
    "/.htpasswd",
    "/.git.bak",
]

ORDINARY_PAGES = ["/shop/cart.php", "/forum/viewtopic.php"]


async def _flagged(path: str, template: str | None) -> bool:
    request = MockGuardRequest(path=path)
    if template is not None:
        declare_route(request, template)
    result = await detect_penetration_attempt(
        request, SecurityConfig(enable_redis=False)
    )
    return result.is_threat


def test_the_fourteen_paths_are_the_rows_fourteen() -> None:
    assert len(GATED_BY_A_LITERAL_ROUTE + FLAGGED_WITH_A_LITERAL_ROUTE_AS_ON_V440) == 14


@pytest.mark.asyncio
@pytest.mark.parametrize("path", GATED_BY_A_LITERAL_ROUTE + ORDINARY_PAGES)
async def test_a_literal_route_clears_an_item_one_row(path: str) -> None:
    assert await _flagged(path, path) is False


@pytest.mark.asyncio
@pytest.mark.parametrize("template", [CATCH_ALL, None])
@pytest.mark.parametrize("path", GATED_BY_A_LITERAL_ROUTE + ORDINARY_PAGES)
async def test_a_catch_all_or_no_route_knowledge_flags_an_item_one_row(
    path: str, template: str | None
) -> None:
    assert await _flagged(path, template) is True


@pytest.mark.asyncio
@pytest.mark.parametrize("template", [None, CATCH_ALL, "LITERAL"])
@pytest.mark.parametrize("path", FLAGGED_WITH_A_LITERAL_ROUTE_AS_ON_V440)
async def test_a_v440_file_name_row_flags_whatever_the_route_knowledge(
    path: str, template: str | None
) -> None:
    assert await _flagged(path, path if template == "LITERAL" else template) is True
