import json
import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_TOOLS = _ROOT / "specs" / "fixtures" / "tools"
_CASES = _ROOT / "specs" / "fixtures" / "cases"
_GENERATORS = (
    "generate_fixtures.py",
    "generate_cost_cases.py",
    "generate_safety_gates.py",
)


def _spec_version() -> str:
    match = re.search(
        r'^SPEC_VERSION = "([^"]+)"$', _text(_TOOLS / "spec_version.py"), re.M
    )
    assert match
    return match.group(1)


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_the_three_generators_import_the_one_spec_version_and_define_none() -> None:
    importers = [
        name
        for name in _GENERATORS
        if "\nfrom spec_version import SPEC_VERSION\n" in _text(_TOOLS / name)
    ]
    definers = [
        path.name
        for path in sorted(_TOOLS.glob("*.py"))
        if re.search(r"^SPEC_VERSION\s*=", _text(path), re.M)
        or re.search(r'"spec_version": "\d', _text(path))
    ]

    assert (importers, definers) == (list(_GENERATORS), ["spec_version.py"])


def test_every_case_file_and_the_index_carry_the_one_spec_version() -> None:
    stamps = {
        path.name: json.loads(_text(path)).get("spec_version")
        for path in sorted(_CASES.glob("*.json"))
    }

    assert stamps
    assert {n: v for n, v in stamps.items() if v != _spec_version()} == {}


def test_the_spec_readme_states_the_spec_version_and_no_stale_case_count() -> None:
    readme = _text(_ROOT / "specs" / "README.md")

    assert f"- **Spec version**: `{_spec_version()}`" in readme
    assert re.search(r"\d+ cases across \d+ suites", readme) is None
