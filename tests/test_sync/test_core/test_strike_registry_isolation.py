import os
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import guard_core
from guard_core.sync.core.checks import _strike_forget
from guard_core.sync.core.checks._strike_forget import register_strike_middleware

REPO_ROOT = Path(guard_core.__file__).resolve().parents[1]

_kept_alive: list[Any] = []

_TWO_TESTS_IN_ORDER = Path(__file__).with_name("_two_strike_registry_tests_in_order.py")


def test_a_test_may_register_a_mock_middleware_that_outlives_it() -> None:
    middleware = MagicMock()
    _kept_alive.append(middleware)
    register_strike_middleware(middleware)

    assert middleware in _strike_forget._registered_middlewares()


def test_the_next_test_starts_with_an_empty_strike_registry(tmp_path: Path) -> None:
    (tmp_path / "conftest.py").write_text('pytest_plugins = ["tests.conftest"]\n')
    (tmp_path / "test_inner.py").write_text(_TWO_TESTS_IN_ORDER.read_text())
    env = dict(os.environ)
    env["PYTHONPATH"] = f"{REPO_ROOT}{os.pathsep}{env.get('PYTHONPATH', '')}"

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(REPO_ROOT / "pyproject.toml"),
            "--rootdir",
            str(tmp_path),
            "-p",
            "no:cacheprovider",
            "--no-cov",
            "-q",
            str(tmp_path / "test_inner.py"),
        ],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert "2 passed" in result.stdout, result.stdout
