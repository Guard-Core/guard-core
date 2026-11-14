import logging
import re
import time
from collections.abc import Generator, Iterator
from typing import Any
from unittest.mock import MagicMock

import pytest

from guard_core.exceptions import PatternScanError
from guard_core.models import SyncSecurityConfig
from guard_core.sync._utils import detection_scan as scan_module
from guard_core.sync.core.checks.implementations.suspicious_activity import (
    SuspiciousActivityCheck,
)
from guard_core.sync.core.checks.pipeline import SecurityCheckPipeline
from guard_core.sync.detection_engine import compiler as compiler_module
from guard_core.sync.handlers import _suspatterns_regex as regex_module
from guard_core.sync.handlers.suspatterns_handler import (
    _CTX_ALL,
    SusPatternsManager,
    sus_patterns_handler,
)
from tests.test_sync.conftest import SyncMockGuardRequest

CLIENT = "203.0.113.9"
_CUSTOM_ROW = r"zzz_scan_error_probe_zzz"
_SECRET_ROW = r"zzz_secret_row_zzz"


def _config(**overrides: object) -> SyncSecurityConfig:
    settings: dict[str, Any] = {"fail_secure": True, **overrides}
    return SyncSecurityConfig(enable_redis=False, **settings)


@pytest.fixture
def custom_row() -> Generator[SyncSecurityConfig, None]:
    config = _config()
    sus_patterns_handler.configure(config)
    sus_patterns_handler.add_pattern(_CUSTOM_ROW, custom=True)
    yield config
    sus_patterns_handler.remove_pattern(_CUSTOM_ROW, custom=True)
    sus_patterns_handler.configure(SyncSecurityConfig())


@pytest.fixture
def isolated_manager(monkeypatch: pytest.MonkeyPatch) -> Iterator[SusPatternsManager]:
    monkeypatch.setattr(SusPatternsManager, "_instance", None)
    monkeypatch.setattr(SusPatternsManager, "_config", None)
    yield SusPatternsManager(_config())


def _pipeline(config: SyncSecurityConfig) -> SecurityCheckPipeline:
    middleware = MagicMock()
    middleware.config = config
    middleware.logger = logging.getLogger("test_scan_error_follows_fail_secure")
    middleware.suspicious_request_counts = {}
    middleware.event_bus.send_middleware_event = MagicMock()
    middleware.create_error_response = MagicMock(
        side_effect=lambda status_code, default_message: MagicMock(
            status_code=status_code, headers={}
        )
    )
    middleware.route_resolver.should_bypass_check = lambda *_: False
    middleware.ip_ban_manager = MagicMock()
    return SecurityCheckPipeline([SuspiciousActivityCheck(middleware)], config=config)


def _request(value: str) -> SyncMockGuardRequest:
    request = SyncMockGuardRequest(path="/api", query_params={"q": value})
    request.state.client_ip = CLIENT
    request.state.route_config = None
    return request


def _raise_from_the_worker(*_args: object, **_kwargs: object) -> None:
    raise RuntimeError("worker blew up")


def test_a_windowed_finder_that_raises_raises_pattern_scan_error(
    isolated_manager: SusPatternsManager, caplog: pytest.LogCaptureFixture
) -> None:
    def broken_finder(_content: str) -> Iterator[re.Match]:
        raise RuntimeError("finder blew up")

    with caplog.at_level(logging.ERROR), pytest.raises(PatternScanError) as raised:
        isolated_manager._check_windowed_pattern(
            re.compile(_SECRET_ROW),
            broken_finder,
            "content",
            time.monotonic(),
            "custom",
            "unknown",
        )

    assert isinstance(raised.value.__cause__, RuntimeError)
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "windowed regex search" in errors[0]


def test_the_legacy_search_that_raises_raises_pattern_scan_error(
    isolated_manager: SusPatternsManager, monkeypatch: pytest.MonkeyPatch
) -> None:
    isolated_manager._compiler = None
    monkeypatch.setattr(regex_module, "_await_regex_future", _raise_from_the_worker)

    with pytest.raises(PatternScanError):
        isolated_manager._check_pattern_with_timeout(
            re.compile("evil"), "so evil", CLIENT, time.monotonic()
        )


def test_the_scan_does_not_fall_back_to_the_basic_check_on_a_scan_error(
    custom_row: SyncSecurityConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(compiler_module, "wait_for_regex_run", _raise_from_the_worker)

    with pytest.raises(PatternScanError):
        scan_module._check_value_enhanced(
            "hello", "query_param", CLIENT, "corr", None, True
        )


def test_a_scan_error_blocks_with_500_under_fail_secure(
    custom_row: SyncSecurityConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(compiler_module, "wait_for_regex_run", _raise_from_the_worker)

    response = _pipeline(custom_row).execute(_request("hello"))

    assert response is not None
    assert response.status_code == 500


def test_a_scan_error_is_logged_and_passes_when_fail_secure_is_off(
    custom_row: SyncSecurityConfig,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(compiler_module, "wait_for_regex_run", _raise_from_the_worker)
    config = _config(fail_secure=False)
    sus_patterns_handler.configure(config)

    with caplog.at_level(logging.ERROR):
        response = _pipeline(config).execute(_request("hello"))

    assert response is None
    assert any("Error in security check" in r.getMessage() for r in caplog.records)


def test_a_scan_error_in_passive_mode_passes(
    custom_row: SyncSecurityConfig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(compiler_module, "wait_for_regex_run", _raise_from_the_worker)
    config = _config(passive_mode=True)
    sus_patterns_handler.configure(config)

    assert _pipeline(config).execute(_request("hello")) is None


def test_the_error_names_no_pattern_and_no_content(
    custom_row: SyncSecurityConfig,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    monkeypatch.setattr(compiler_module, "wait_for_regex_run", _raise_from_the_worker)
    row = (re.compile(_SECRET_ROW), _CTX_ALL, "custom")
    sus_patterns_handler.compiled_custom_patterns.add(row)

    try:
        with caplog.at_level(logging.DEBUG):
            _pipeline(custom_row).execute(_request("private-user-input"))
    finally:
        sus_patterns_handler.compiled_custom_patterns.discard(row)

    assert str(PatternScanError()) == "a pattern scan raised an unexpected error"
    checked = [
        r.getMessage() for r in caplog.records if "Error in security" in r.getMessage()
    ]
    assert checked
    assert all("private-user-input" not in message for message in checked)
