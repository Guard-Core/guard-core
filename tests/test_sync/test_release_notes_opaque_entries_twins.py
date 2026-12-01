from pathlib import Path

_REPO_ROOT = next(
    parent
    for parent in Path(__file__).resolve().parents
    if (parent / "CHANGELOG.md").is_file()
)
_PHRASES = (
    "A signature, token or other opaque value is no longer flagged",
    "A word inside an opaque token, bordered by a hyphen or an underscore",
    "A bare pickle module name is flagged again wherever v4.4.0 flagged it",
)


def _entry(path: Path, heading: str, phrase: str) -> str:
    text = path.read_text(encoding="utf-8")
    section = text.split(f"\n{heading}\n", 1)[1].split("\n___\n", 1)[0]
    return next(line for line in section.splitlines() if phrase in line)


def test_the_opaque_value_entries_are_word_for_word_the_same_in_both_files() -> None:
    changelog = _REPO_ROOT / "CHANGELOG.md"
    release_notes = _REPO_ROOT / "docs" / "release-notes.md"
    for phrase in _PHRASES:
        assert _entry(changelog, "[Unreleased]", phrase) == _entry(
            release_notes, "Unreleased", phrase
        ), phrase
