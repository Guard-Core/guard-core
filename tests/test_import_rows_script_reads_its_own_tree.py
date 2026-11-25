import shutil
import subprocess
import sys
from pathlib import Path

TESTS = next(p for p in Path(__file__).resolve().parents if p.name == "tests")
TREE = TESTS.parent
SCRIPT = TREE / "scripts" / "generate_import_rows.py"
_PACKAGE_LINE = "guard_core imported from "


def _run_the_way_ci_runs_it(
    script: Path, *arguments: str, decoy: Path
) -> subprocess.CompletedProcess[str]:
    """``python scripts/generate_import_rows.py [--check]`` (ci.yml, the Makefile and
    the pre-commit hook all run this form), from a directory that is not the tree and
    with a different guard_core ahead of any installed one: the script must still
    build and check the table from the tree it sits in."""
    (decoy / "guard_core").mkdir(parents=True)
    (decoy / "guard_core" / "__init__.py").write_text("")
    environment = {"PYTHONPATH": str(decoy), "PATH": "/usr/bin:/bin"}
    return subprocess.run(
        [sys.executable, "-W", "ignore", str(script), *arguments],
        cwd=decoy,
        env=environment,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )


def test_check_imports_and_names_the_guard_core_of_the_tree_it_sits_in(
    tmp_path: Path,
) -> None:
    result = _run_the_way_ci_runs_it(SCRIPT, "--check", decoy=tmp_path / "other")

    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{_PACKAGE_LINE}{TREE / 'guard_core' / '__init__.py'}\n" in result.stdout, (
        result.stdout
    )


def test_the_rewrite_form_builds_the_table_from_the_tree_it_sits_in(
    tmp_path: Path,
) -> None:
    copy = tmp_path / "tree"
    for name in ("guard_core", "specs/fixtures/cases", "scripts"):
        shutil.copytree(
            TREE / name,
            copy / name,
            ignore=shutil.ignore_patterns("__pycache__"),
        )
    table = copy / "guard_core" / "_builtin_import_rows.py"
    table.write_text("IMPORT_COMPILED_ROWS: tuple[str, ...] = ()\n")

    result = _run_the_way_ci_runs_it(
        copy / "scripts" / "generate_import_rows.py", decoy=tmp_path / "other"
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        table.read_text()
        == (TREE / "guard_core" / "_builtin_import_rows.py").read_text()
    )
