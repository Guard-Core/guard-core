from pathlib import Path

from guard_core.models import VALID_BYPASS_CHECKS

REPO = next(p for p in Path(__file__).resolve().parents if (p / "docs").is_dir())
DOC = REPO / "docs" / "adapters" / "decorators.md"
ALL_WARNING = (
    "`all` skips every check, including the banned-IP check, so a banned client "
    "reaches the route. Emergency mode stays enforced under `all`."
)
TABLE_HEADING = "Bypass Tokens\n-------------\n"


def bypass_table_rows(text: str) -> dict[str, str]:
    section = text.split(TABLE_HEADING, 1)[1].split("\n\n", 2)[1]
    cells = (line.split("|")[1:3] for line in section.splitlines()[2:])
    return {token.strip(): skips.strip() for token, skips in cells}


def test_the_decorator_docs_list_exactly_the_bypass_tokens() -> None:
    rows = bypass_table_rows(DOC.read_text(encoding="utf-8"))

    assert set(rows) == {f"`{token}`" for token in VALID_BYPASS_CHECKS}


def test_a_stale_row_in_the_table_is_not_a_bypass_token() -> None:
    text = DOC.read_text(encoding="utf-8")
    stale = text.replace("| `clouds` |", "| `gone_token` | Nothing |\n| `clouds` |", 1)

    assert "`gone_token`" in bypass_table_rows(stale)
    assert set(bypass_table_rows(stale)) != {f"`{t}`" for t in VALID_BYPASS_CHECKS}


def test_the_ip_row_says_it_also_skips_the_routes_own_require_ip() -> None:
    assert "`require_ip`" in bypass_table_rows(DOC.read_text(encoding="utf-8"))["`ip`"]


def test_the_decorator_docs_warn_that_all_lets_a_banned_client_through() -> None:
    assert ALL_WARNING in DOC.read_text(encoding="utf-8")
