import logging
import os
import re
import secrets
import sys
import threading
import time
import uuid
from collections.abc import Callable, Generator, Iterator, Sequence
from contextlib import contextmanager
from importlib.machinery import ModuleSpec
from pathlib import Path
from types import FrameType, ModuleType
from typing import Any, Protocol, TypeVar, cast
from unittest.mock import MagicMock, patch

import pytest
from guard_agent.models import AgentConfig, SecurityEvent, SecurityMetric
from pytest import TempPathFactory

from guard_core import _parked_records
from guard_core.models import SyncSecurityConfig
from guard_core.protocols.request_protocol import RequestState
from guard_core.sync._utils import body_reader
from guard_core.sync._utils import detection_scan as _detection_scan_module
from guard_core.sync._utils import ip_extraction as _ip_extraction_module
from guard_core.sync._utils import log_privacy as _log_privacy_module
from guard_core.sync._utils import rule_attribution as _rule_attribution_module
from guard_core.sync._utils.app_scope import WeakableConfig
from guard_core.sync.core.checks.implementations import (
    emergency_mode as _emergency_mode_module,
)
from guard_core.sync.core.checks.implementations import (
    suspicious_activity as _suspicious_activity_module,
)
from guard_core.sync.core.events import logfire_handler as _logfire_handler_module
from guard_core.sync.core.events import otel_handler as _otel_handler_module
from guard_core.sync.core.initialization import (
    _handler_initializer_steps as _handler_initializer_steps_module,
)
from guard_core.sync.handlers import _behavior_throttle as _behavior_throttle_module
from guard_core.sync.handlers import _cloud_followers as _cloud_followers_module
from guard_core.sync.handlers import cloud_handler as _cloud_module
from guard_core.sync.handlers import dynamic_rule_handler as _dynamic_rule_module
from guard_core.sync.handlers import ipban_handler as _ipban_module
from guard_core.sync.handlers import ratelimit_handler as _ratelimit_module
from guard_core.sync.handlers import (
    security_headers_handler as _security_headers_module,
)
from guard_core.sync.handlers import suspatterns_handler as _suspatterns_module
from guard_core.sync.handlers.cloud_handler import (
    _ALL_PROVIDERS,
    CloudManager,
    cloud_handler,
)
from guard_core.sync.handlers.dynamic_rule_handler import DynamicRuleManager
from guard_core.sync.handlers.ipban_handler import IPBanManager
from guard_core.sync.handlers.ipinfo_handler import IPInfoManager
from guard_core.sync.handlers.redis_handler import RedisManager
from guard_core.sync.handlers.security_headers_handler import SecurityHeadersManager
from guard_core.sync.handlers.suspatterns_handler import (
    _LEGACY_DETECTION_STATE,
    SusPatternsManager,
    sus_patterns_handler,
)
from tests.test_sync.engine_redis_commands import unwatch_all_engine_commands

_suspatterns_module._legacy_detection_warned = True

# A log helper that finds neither a config nor an app scope is an entry point that
# runs outside both. With GUARD_CORE_STRICT_UNSCOPED_LOG_HELPERS=1 it raises, so
# such a path is found instead of logged by the fallback; the marker and fallback
# tests turn the switch on (or off) for themselves.
_parked_records.raise_on_unscoped_log_helpers(
    os.environ.get("GUARD_CORE_STRICT_UNSCOPED_LOG_HELPERS") == "1"
)

IPINFO_TOKEN = os.getenv("IPINFO_TOKEN") or "test_token"
REDIS_URL = os.getenv("REDIS_URL") or "redis://localhost:6538"
_REDIS_PREFIX_BASE = os.getenv("REDIS_PREFIX") or "test:guard_core:"
REDIS_PREFIX = f"{_REDIS_PREFIX_BASE}{os.getpid()}:{secrets.token_hex(4)}:"


def suite_redis_prefix(tag: str) -> str:
    return f"{REDIS_PREFIX}{tag}:{uuid.uuid4().hex}:"


_TEST_AGENT_DIR = Path(__file__).parent / "test_agent"
_TEST_SUS_PATTERNS_DIR = Path(__file__).parent / "test_sus_patterns"
_TEST_CLOUD_IPS_DIR = Path(__file__).parent / "test_cloud_ips"
_TEST_UTILS_DIR = Path(__file__).parent / "test_utils"
_CLOUD_IP_REDIS_PREFIX = f"test:guard_core_cloud_ip_isolation:{uuid.uuid4().hex}:"


_DetectionSingletonSnapshot = tuple[Any, Any, Any, Any, Any, Any, Any]
_detection_singleton_snapshots: dict[int, _DetectionSingletonSnapshot] = {}

_SusPatternsSnapshot = tuple[
    SusPatternsManager | None,
    WeakableConfig[SyncSecurityConfig | None] | None,
    list[str] | None,
    set[str],
]
_sus_patterns_snapshots: dict[int, _SusPatternsSnapshot] = {}


def _snapshot_sus_patterns() -> _SusPatternsSnapshot:
    instance = SusPatternsManager._instance
    config = SusPatternsManager._config
    patterns = instance.patterns.copy() if instance else None
    custom_patterns = instance.custom_patterns.copy() if instance else set()
    return instance, config, patterns, custom_patterns


def _snapshot_detection_singleton() -> _DetectionSingletonSnapshot:
    _suspatterns_module._APP_PATTERN_MANAGERS.forget_default()
    handler = _suspatterns_module.sus_patterns_handler
    return (
        handler._detection_state,
        SusPatternsManager._instance,
        SusPatternsManager._config,
        _suspatterns_module.sus_patterns_handler,
        SusPatternsManager._sensitive_headers_union,
        SusPatternsManager._sensitive_params_union,
        SusPatternsManager._sensitive_body_fields_union,
    )


def _restore_detection_singleton(snapshot: _DetectionSingletonSnapshot) -> None:
    (
        saved_state,
        saved_instance,
        saved_config,
        saved_global,
        saved_sensitive_headers_union,
        saved_sensitive_params_union,
        saved_sensitive_body_fields_union,
    ) = snapshot
    handler = _suspatterns_module.sus_patterns_handler
    handler._detection_state = saved_state
    SusPatternsManager._instance = saved_instance
    SusPatternsManager._config = saved_config
    _suspatterns_module.sus_patterns_handler = saved_global
    _suspatterns_module._APP_PATTERN_MANAGERS.forget_default()
    SusPatternsManager._sensitive_headers_union = saved_sensitive_headers_union
    SusPatternsManager._sensitive_params_union = saved_sensitive_params_union
    SusPatternsManager._sensitive_body_fields_union = saved_sensitive_body_fields_union


def _restore_submodule_identity(module: ModuleType) -> None:
    """Undo a test that reimported a submodule (`sys.modules.pop` + fresh
    `import_module`/`reload`), which rebinds the module as a *package*
    attribute but leaves the old, still-imported package attribute pointing
    at an orphaned module object that later `unittest.mock.patch()` calls
    (which resolve targets via attribute traversal, not `sys.modules`) will
    silently patch instead of the real one.
    """
    sys.modules[module.__name__] = module
    package_name, _, leaf = module.__name__.rpartition(".")
    package = sys.modules.get(package_name)
    if package is not None:
        setattr(package, leaf, module)


def _guard_core_logger_names() -> list[str]:
    return [
        name
        for name, obj in logging.Logger.manager.loggerDict.items()
        if isinstance(obj, logging.Logger)
        and (name == "guard_core" or name.startswith("guard_core."))
    ]


@pytest.fixture(autouse=True)
def _close_engine_command_monitors() -> Iterator[None]:
    yield
    unwatch_all_engine_commands()


@pytest.fixture(autouse=True)
def _isolate_guard_core_logger_levels() -> Iterator[None]:
    original_root_level = logging.getLogger().level
    original_levels = {
        name: logging.getLogger(name).level for name in _guard_core_logger_names()
    }
    yield
    logging.getLogger().setLevel(original_root_level)
    for name in _guard_core_logger_names():
        logging.getLogger(name).setLevel(original_levels.get(name, logging.NOTSET))


@pytest.fixture(autouse=True)
def _isolate_event_handler_modules() -> Iterator[None]:
    yield
    _restore_submodule_identity(_otel_handler_module)
    _restore_submodule_identity(_logfire_handler_module)


_ORIGINAL_IP_BAN_MANAGER = _ipban_module.ip_ban_manager
_ORIGINAL_SECURITY_HEADERS_MANAGER = _security_headers_module.security_headers_manager


def _reset_untrusted_forwarded_for_tracking() -> None:
    _ip_extraction_module._untrusted_peers.clear()
    _suspicious_activity_module._disabled_detection_samples.clear()
    _emergency_mode_module._emergency_samples.clear()
    _handler_initializer_steps_module._init_failure_samples.clear()


def _reset_ip_ban_manager() -> None:
    IPBanManager._instance = _ORIGINAL_IP_BAN_MANAGER
    _ipban_module.ip_ban_manager = _ORIGINAL_IP_BAN_MANAGER
    _ORIGINAL_IP_BAN_MANAGER.banned_ips.clear()
    _ORIGINAL_IP_BAN_MANAGER.banned_networks.clear()
    _ORIGINAL_IP_BAN_MANAGER.rule_exempt_networks = ()
    _ORIGINAL_IP_BAN_MANAGER._forget_shared_state()
    _ORIGINAL_IP_BAN_MANAGER._ban_version_checked_at = 0.0
    _ORIGINAL_IP_BAN_MANAGER._rule_owner_answers = {}
    _rule_attribution_module.set_attribution_view(None)
    _ORIGINAL_IP_BAN_MANAGER.redis_handler = None
    _ORIGINAL_IP_BAN_MANAGER.agent_handler = None
    _ORIGINAL_IP_BAN_MANAGER.evictions_count = 0
    _ORIGINAL_IP_BAN_MANAGER.config = None
    _ipban_module._forget_app_binding(_ORIGINAL_IP_BAN_MANAGER)


def _reset_cloud_handler() -> None:
    from guard_core.sync.handlers.cloud_ip_stores import InMemoryCloudIpStore

    CloudManager._instance = cloud_handler
    cloud_handler.ip_ranges = {provider: set() for provider in _ALL_PROVIDERS}
    cloud_handler.network_regions = {provider: {} for provider in _ALL_PROVIDERS}
    cloud_handler.last_updated = {provider: None for provider in _ALL_PROVIDERS}
    cloud_handler.redis_handler = None
    cloud_handler.agent_handler = None
    cloud_handler._store = InMemoryCloudIpStore()
    cloud_handler._refresh_task = None
    cloud_handler._refresh_in_flight = False
    cloud_handler._empty_ranges_warned_at = {}
    cloud_handler._range_failures = 0
    cloud_handler._range_retry_at = None
    _cloud_module._GRACE_CLOCKS.clear()
    _cloud_followers_module._CLOUD_FOLLOWERS.clear()
    _behavior_throttle_module._throttle_outage.reset()
    _ratelimit_module._rate_limit_outage.reset()
    cloud_handler._corrupt_cache_warned_at.clear()
    cloud_handler._forget_the_switch_state_of_the_parent()
    cloud_handler._switch_failures = 0
    cloud_handler._switch_retry_at = 0.0
    cloud_handler._switch_retry_store = None
    cloud_handler.store_switched = False
    _cloud_module._APP_CLOUD_MANAGERS.forget_default()


def _cancel_staleness_timers() -> None:
    for thread in threading.enumerate():
        if (
            isinstance(thread, threading.Timer)
            and thread.function.__name__ == "_mark_refresh_due"
        ):
            thread.cancel()


def _reset_ipinfo_manager() -> None:
    instance = IPInfoManager._instance
    if instance is not None:
        if instance.reader:
            instance.reader.close()
        instance.agent_handler = None
        instance.redis_handler = None
        instance._bound_redis_refs = ()
    IPInfoManager._instance = None


_APP_RULE_MANAGERS_OWN = _dynamic_rule_module._APP_RULE_MANAGERS._own


def _reset_dynamic_rule_manager() -> None:
    bound = [
        manager
        for ref in list(_APP_RULE_MANAGERS_OWN._entries.values())
        if (manager := ref()) is not None
    ]
    for instance in [DynamicRuleManager._instance, *bound]:
        if instance is not None:
            if instance.update_task:
                instance.stop()
            instance.agent_handler = None
            instance.redis_handler = None
    DynamicRuleManager._instance = None
    _dynamic_rule_module._APP_RULE_MANAGERS.forget_default()


def _reset_redis_manager() -> None:
    instance = RedisManager._instance
    if instance is not None:
        instance.close()
        instance.agent_handler = None
    RedisManager._instance = None


SINGLETON_RESET_HELPERS: dict[str, Callable[[], Any]] = {
    "CloudManager": _reset_cloud_handler,
    "IPInfoManager": _reset_ipinfo_manager,
    "DynamicRuleManager": _reset_dynamic_rule_manager,
    "RedisManager": _reset_redis_manager,
}


def _reset_detection_scan_budgets() -> None:
    _detection_scan_module._scanned_value_count.set(0)
    _detection_scan_module._scan_value_cap.set(
        _detection_scan_module._DEFAULT_MAX_SCAN_VALUES
    )
    _detection_scan_module._scanned_char_count.set(0)
    _detection_scan_module._scan_char_cap.set(
        _detection_scan_module._DEFAULT_MAX_SCAN_CHARS
    )
    _detection_scan_module._scan_char_cap_warned.set(False)
    _detection_scan_module._json_depth_cap.set(
        _detection_scan_module._DEFAULT_MAX_JSON_DEPTH
    )
    _detection_scan_module._json_depth_warned.set(False)


def _reset_security_headers_manager() -> None:
    SecurityHeadersManager._instance = _ORIGINAL_SECURITY_HEADERS_MANAGER
    _security_headers_module.security_headers_manager = (
        _ORIGINAL_SECURITY_HEADERS_MANAGER
    )
    _ORIGINAL_SECURITY_HEADERS_MANAGER.reset()
    _ORIGINAL_SECURITY_HEADERS_MANAGER.agent_handler = None
    _ORIGINAL_SECURITY_HEADERS_MANAGER.redis_handler = None


class MockState:
    def __init__(self) -> None:
        self._attrs: dict[str, object] = {}

    def __getattr__(self, name: str) -> object:
        if name == "_attrs":
            return super().__getattribute__(name)
        return self._attrs.get(name)

    def __setattr__(self, name: str, value: object) -> None:
        if name == "_attrs":
            super().__setattr__(name, value)
        else:
            self._attrs[name] = value


class _HasRequestState(Protocol):
    @property
    def state(self) -> RequestState: ...


_R = TypeVar("_R", bound=_HasRequestState)


def declare_route(request: _R, template: str) -> _R:
    request.state.guard_route_template = template
    return request


class SyncMockGuardRequest:
    def __init__(
        self,
        path: str = "/",
        method: str = "GET",
        headers: dict[str, str] | None = None,
        client_host: str | None = "127.0.0.1",
        scheme: str = "https",
        query_params: dict[str, str] | None = None,
        body_content: bytes = b"",
        scope: dict[str, Any] | None = None,
    ) -> None:
        self._path = path
        self._method = method
        self._headers = headers or {}
        self._client_host = client_host
        self._scheme = scheme
        self._query_params = query_params or {}
        self._body = body_content
        self._state = MockState()
        self._scope = scope or {}

    @property
    def url_path(self) -> str:
        return self._path

    @property
    def url_scheme(self) -> str:
        return self._scheme

    @property
    def url_full(self) -> str:
        return f"{self._scheme}://test{self._path}"

    def url_replace_scheme(self, scheme: str) -> str:
        return f"{scheme}://test{self._path}"

    @property
    def method(self) -> str:
        return self._method

    @property
    def client_host(self) -> str | None:
        return self._client_host

    @property
    def headers(self) -> dict[str, str]:
        return self._headers

    @property
    def query_params(self) -> dict[str, str]:
        return self._query_params

    def body(self) -> bytes:
        return self._body

    @property
    def state(self) -> MockState:
        return self._state

    @property
    def scope(self) -> dict[str, Any]:
        return self._scope


class MockGuardResponse:
    def __init__(
        self,
        content: str = "",
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._status_code = status_code
        self._headers: dict[str, str] = headers or {}
        self._body = content.encode() if isinstance(content, str) else content

    @property
    def status_code(self) -> int:
        return self._status_code

    @property
    def headers(self) -> dict[str, str]:
        return self._headers

    @property
    def body(self) -> bytes:
        return self._body


class MockGuardResponseFactory:
    def create_response(self, content: str, status_code: int) -> MockGuardResponse:
        return MockGuardResponse(content, status_code)

    def create_redirect_response(self, url: str, status_code: int) -> MockGuardResponse:
        return MockGuardResponse(f"Redirect to {url}", status_code, {"Location": url})


def pytest_runtest_setup(item: pytest.Item) -> None:
    """Runs before any fixture setup for the item: pluggy calls this
    conftest-registered hookimpl before the earlier-registered core
    _pytest.runner hookimpl that triggers fixture setup."""
    if item.path.is_relative_to(_TEST_SUS_PATTERNS_DIR):
        _sus_patterns_snapshots[id(item)] = _snapshot_sus_patterns()

    _detection_singleton_snapshots[id(item)] = _snapshot_detection_singleton()

    _reset_untrusted_forwarded_for_tracking()
    _reset_ip_ban_manager()
    _reset_cloud_handler()
    _reset_detection_scan_budgets()
    _reset_security_headers_manager()
    _reset_ipinfo_manager()


def pytest_runtest_teardown(item: pytest.Item) -> None:
    """Runs before any fixture finalizer for the item, for the same LIFO
    reason as pytest_runtest_setup above: this hookimpl runs before the
    core _pytest.runner hookimpl that triggers fixture teardown."""
    sus_patterns_snapshot = _sus_patterns_snapshots.pop(id(item), None)
    if sus_patterns_snapshot is not None:
        (
            original_instance,
            original_config,
            original_patterns,
            original_custom_patterns,
        ) = sus_patterns_snapshot

        if SusPatternsManager._instance:
            SusPatternsManager._instance.reset()

        SusPatternsManager._instance = original_instance
        SusPatternsManager._config = original_config

        if original_instance and original_patterns is not None:
            original_instance.patterns = original_patterns
            original_instance.custom_patterns = original_custom_patterns

    spm = type(sus_patterns_handler)
    spm._instance = sus_patterns_handler
    spm._config = None
    _suspatterns_module.sus_patterns_handler = sus_patterns_handler
    sus_patterns_handler.patterns = [p[0] for p in spm._pattern_definitions]
    sus_patterns_handler.compiled_patterns = [
        (re.compile(pattern, re.IGNORECASE), contexts, category)
        for pattern, contexts, category in spm._pattern_definitions
    ]
    sus_patterns_handler.custom_patterns = set()
    sus_patterns_handler.compiled_custom_patterns = set()
    sus_patterns_handler._detection_state = _LEGACY_DETECTION_STATE
    _suspatterns_module._legacy_detection_warned = True

    _reset_ip_ban_manager()
    _reset_cloud_handler()
    _reset_detection_scan_budgets()
    _reset_security_headers_manager()
    _reset_dynamic_rule_manager()
    _cancel_staleness_timers()

    snapshot = _detection_singleton_snapshots.pop(id(item), None)
    if snapshot is not None:
        _restore_detection_singleton(snapshot)


_GEO_THREAD_GRACE_SECONDS = 12.0


@pytest.fixture(autouse=True)
def _geo_tests_leave_no_thread_behind(
    request: pytest.FixtureRequest,
) -> Generator[None, None, None]:
    """A forked child of a process with live threads is how run 1 of the WP22
    round 4 gates died; every geo test ends the threads it started."""
    if not request.path.name.startswith("test_geo_"):
        yield
        return
    before = set(threading.enumerate())
    yield
    deadline = time.monotonic() + _GEO_THREAD_GRACE_SECONDS
    left: list[str] = []
    while time.monotonic() < deadline:
        left = [t.name for t in threading.enumerate() if t not in before]
        if not left:
            return
        time.sleep(0.02)
    pytest.fail(f"threads still alive after the test: {left}")


@pytest.fixture
def security_config() -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_redis=False,
        whitelist=["127.0.0.1"],
        blacklist=["192.168.1.1"],
        blocked_user_agents=[r"badbot"],
        auto_ban_threshold=3,
        auto_ban_duration=300,
        custom_log_file="test_log.log",
        custom_error_responses={
            403: "Custom Forbidden",
            429: "Custom Too Many Requests",
        },
        enable_cors=True,
        cors_allow_origins=["https://example.com"],
        cors_allow_methods=["GET", "POST"],
        cors_allow_headers=["*"],
        cors_allow_credentials=True,
        cors_expose_headers=["X-Custom-Header"],
        cors_max_age=600,
    )


@pytest.fixture(scope="session")
def ipinfo_db_path(tmp_path_factory: TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("ipinfo_data") / "country_asn.mmdb"


@pytest.fixture
def security_config_redis(ipinfo_db_path: Path) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        redis_url=REDIS_URL,
        redis_prefix=REDIS_PREFIX,
        whitelist=["127.0.0.1"],
        blacklist=["192.168.1.1"],
        blocked_user_agents=[r"badbot"],
        auto_ban_threshold=3,
        auto_ban_duration=300,
        custom_log_file="test_log.log",
        custom_error_responses={
            403: "Custom Forbidden",
            429: "Custom Too Many Requests",
        },
        enable_cors=True,
        cors_allow_origins=["https://example.com"],
        cors_allow_methods=["GET", "POST"],
        cors_allow_headers=["*"],
        cors_allow_credentials=True,
        cors_expose_headers=["X-Custom-Header"],
        cors_max_age=600,
    )


def _detection_security_config() -> SyncSecurityConfig:
    return SyncSecurityConfig(
        detection_compiler_timeout=2.0,
        detection_max_content_length=10000,
        detection_preserve_attack_patterns=True,
        detection_semantic_threshold=0.7,
        detection_anomaly_threshold=3.0,
        detection_slow_pattern_threshold=0.1,
        detection_monitor_history_size=1000,
        detection_max_tracked_patterns=1000,
    )


@pytest.fixture
def security_config_with_detection() -> SyncSecurityConfig:
    return _detection_security_config()


@contextmanager
def sus_patterns_manager_with_detection_ctx() -> Generator[SusPatternsManager, None]:
    original_instance = SusPatternsManager._instance
    original_config = SusPatternsManager._config

    SusPatternsManager._instance = None
    SusPatternsManager._config = None

    manager = SusPatternsManager(_detection_security_config())

    try:
        yield manager
    finally:
        manager.reset()
        SusPatternsManager._instance = original_instance
        SusPatternsManager._config = original_config


@pytest.fixture
def sus_patterns_manager_with_detection(
    security_config_with_detection: SyncSecurityConfig,
) -> Generator[SusPatternsManager, None]:
    with sus_patterns_manager_with_detection_ctx() as manager:
        yield manager


def with_detection_manager(
    func: Callable[[SusPatternsManager], None],
) -> Callable[[], None]:
    def wrapper() -> None:
        with sus_patterns_manager_with_detection_ctx() as manager:
            func(manager)

    wrapper.__name__ = func.__name__
    return wrapper


@pytest.fixture(autouse=True)
def redis_cleanup() -> Generator[None, None]:
    config = SyncSecurityConfig(
        redis_url=REDIS_URL,
        redis_prefix=REDIS_PREFIX,
    )
    redis_handler = RedisManager(config)
    redis_handler.initialize()
    try:
        redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        redis_handler.close()
    yield
    redis_handler = RedisManager(config)
    redis_handler.initialize()
    try:
        redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        redis_handler.close()


@pytest.fixture
def mock_guard_agent() -> Generator[Any, Any, Any]:
    import sys
    import types

    mock_guard_agent_module = types.ModuleType("guard_agent")
    guard_agent_ns = cast(Any, mock_guard_agent_module)
    guard_agent_ns.SecurityEvent = SecurityEvent
    guard_agent_ns.SecurityMetric = SecurityMetric
    guard_agent_ns.AgentConfig = AgentConfig

    mock_models_module = types.ModuleType("guard_agent.models")
    guard_agent_models_ns = cast(Any, mock_models_module)
    guard_agent_models_ns.SecurityEvent = SecurityEvent
    guard_agent_models_ns.SecurityMetric = SecurityMetric
    guard_agent_models_ns.AgentConfig = AgentConfig
    guard_agent_ns.models = mock_models_module

    mock_agent_handler = MagicMock()
    mock_guard_agent_func = MagicMock(return_value=mock_agent_handler)
    guard_agent_ns.guard_agent = mock_guard_agent_func

    original_modules = {}
    modules_to_mock = [
        "guard_agent",
        "guard_agent.models",
    ]

    for module_name in modules_to_mock:
        if module_name in sys.modules:
            original_modules[module_name] = sys.modules[module_name]

    sys.modules["guard_agent"] = mock_guard_agent_module
    sys.modules["guard_agent.models"] = mock_models_module

    with (
        patch(
            "guard_core.sync.handlers.behavior_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.cloud_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.dynamic_rule_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.decorators.base.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.ipban_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.ipinfo_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.ratelimit_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.redis_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.handlers.suspatterns_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.sync.utils.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.models.AgentConfig",
            AgentConfig,
            create=True,
        ),
    ):
        try:
            yield mock_guard_agent_module
        finally:
            for module_name in modules_to_mock:
                if module_name in original_modules:
                    sys.modules[module_name] = original_modules[module_name]
                elif module_name in sys.modules:
                    del sys.modules[module_name]


@pytest.fixture(autouse=True)
def mock_dependencies(request: pytest.FixtureRequest) -> Generator[Any, Any, Any]:
    if not request.path.is_relative_to(_TEST_AGENT_DIR):
        yield
        return

    request.getfixturevalue("mock_guard_agent")
    with (
        patch(
            "guard_core.sync.handlers.redis_handler.RedisManager.initialize",
        ),
        patch(
            "guard_core.sync.handlers.ipinfo_handler.IPInfoManager.__new__"
        ) as mock_ipinfo,
        patch(
            "guard_core.sync.handlers.cloud_handler.CloudManager.__new__"
        ) as mock_cloud,
    ):
        mock_ipinfo_instance = MagicMock()
        mock_ipinfo.return_value = mock_ipinfo_instance

        mock_cloud_instance = MagicMock()
        mock_cloud.return_value = mock_cloud_instance
        yield


@pytest.fixture
def config() -> SyncSecurityConfig:
    return SyncSecurityConfig(
        enable_agent=True,
        agent_api_key="test-api-key",
        agent_endpoint="http://test.example.com",
        enable_dynamic_rules=True,
        dynamic_rule_interval=60,
        enable_penetration_detection=True,
        enable_ip_banning=True,
        enable_rate_limiting=True,
        rate_limit=100,
        rate_limit_window=60,
        auto_ban_threshold=5,
    )


@pytest.fixture
def mock_agent_handler() -> MagicMock:
    handler = MagicMock()
    handler.get_dynamic_rules = MagicMock(return_value=None)
    handler.send_event = MagicMock()
    return handler


@pytest.fixture
def mock_redis_handler() -> MagicMock:
    return MagicMock()


@pytest.fixture
def security_config_redis_isolated_prefix(ipinfo_db_path: Path) -> SyncSecurityConfig:
    return SyncSecurityConfig(
        redis_url=REDIS_URL,
        redis_prefix=_CLOUD_IP_REDIS_PREFIX,
        whitelist=["127.0.0.1"],
        blacklist=["192.168.1.1"],
        blocked_user_agents=[r"badbot"],
        auto_ban_threshold=3,
        auto_ban_duration=300,
        custom_log_file="test_log.log",
        custom_error_responses={
            403: "Custom Forbidden",
            429: "Custom Too Many Requests",
        },
        enable_cors=True,
        cors_allow_origins=["https://example.com"],
        cors_allow_methods=["GET", "POST"],
        cors_allow_headers=["*"],
        cors_allow_credentials=True,
        cors_expose_headers=["X-Custom-Header"],
        cors_max_age=600,
    )


def _flush_cloud_ip_redis_namespace() -> None:
    config = SyncSecurityConfig(
        redis_url=REDIS_URL, redis_prefix=_CLOUD_IP_REDIS_PREFIX
    )
    redis_handler = RedisManager(config)
    redis_handler.initialize()
    try:
        redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        redis_handler.close()


@pytest.fixture(autouse=True)
def cloud_ip_redis_isolation(
    request: pytest.FixtureRequest,
) -> Generator[None, None]:
    if not request.path.is_relative_to(_TEST_CLOUD_IPS_DIR):
        yield
        return
    _flush_cloud_ip_redis_namespace()
    yield
    _flush_cloud_ip_redis_namespace()


@pytest.fixture(autouse=True)
def _zero_straddle_overlap_by_default(
    request: pytest.FixtureRequest,
) -> Generator[Any, Any, Any]:
    if not request.path.is_relative_to(_TEST_UTILS_DIR):
        yield
        return

    def _zero_overlap(*, patterns: object = None) -> int:
        return 0

    with patch.object(body_reader, "_straddle_overlap_bytes", _zero_overlap):
        yield


_GUARD_AGENT_FINDER_ATTR = "_guard_core_agent_import_finder"


def _calling_module_name(frame: FrameType | None) -> str | None:
    while frame is not None:
        filename = frame.f_code.co_filename
        if "importlib" not in filename and not filename.startswith("<frozen"):
            name: str | None = frame.f_globals.get("__name__")
            return name
        frame = frame.f_back
    return None


def _is_guard_core_module(name: str | None) -> bool:
    return name is not None and (name == "guard_core" or name.startswith("guard_core."))


def _guard_agent_import_is_allowed(caller: str, fullname: str) -> bool:
    if caller == "guard_core._pydantic_plugin_mute":
        return True
    return caller == "guard_core.models" and fullname == "guard_agent"


class _GuardAgentImportFinder:
    def __init__(self) -> None:
        self.violations: list[str] = []

    def find_spec(
        self,
        fullname: str,
        path: Sequence[str] | None,
        target: ModuleType | None = None,
    ) -> ModuleSpec | None:
        if fullname == "guard_agent" or fullname.startswith("guard_agent."):
            caller = _calling_module_name(sys._getframe(1))
            if (
                caller is not None
                and _is_guard_core_module(caller)
                and not _guard_agent_import_is_allowed(caller, fullname)
            ):
                self.violations.append(f"{caller} imports {fullname}")
        return None


_MUTED_PLUGIN_SETTINGS = {"logfire": {"record": "off"}}
_TELEMETRY_MODEL_NAMES = ("SecurityEvent", "SecurityMetric", "EventBatch")


def _unmuted_guard_agent_telemetry_models() -> list[str]:
    guard_agent_module = sys.modules.get("guard_agent")
    if guard_agent_module is None:
        return []
    return [
        name
        for name in _TELEMETRY_MODEL_NAMES
        if getattr(guard_agent_module, name).model_config.get("plugin_settings")
        != _MUTED_PLUGIN_SETTINGS
    ]


def pytest_configure(config: pytest.Config) -> None:
    if getattr(sys, _GUARD_AGENT_FINDER_ATTR, None) is not None:
        return
    finder = _GuardAgentImportFinder()
    sys.meta_path.insert(0, finder)
    setattr(sys, _GUARD_AGENT_FINDER_ATTR, finder)
    from guard_core._pydantic_plugin_mute import (
        _mute_pydantic_plugin_instrumentation,
    )

    _mute_pydantic_plugin_instrumentation()


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    finder = getattr(sys, _GUARD_AGENT_FINDER_ATTR, None)
    if finder is not None:
        delattr(sys, _GUARD_AGENT_FINDER_ATTR)
        if finder in sys.meta_path:
            sys.meta_path.remove(finder)
        assert not finder.violations, (
            "guard_agent imported outside the pydantic-plugin-mute allowlist: "
            + "; ".join(finder.violations)
        )
    unmuted = _unmuted_guard_agent_telemetry_models()
    assert not unmuted, (
        "guard_agent is in sys.modules at session end but these telemetry "
        "models were never muted: " + ", ".join(unmuted)
    )


@pytest.fixture
def raw_log_values(monkeypatch: pytest.MonkeyPatch) -> None:
    """The lines of v4.4.0: query values, header values and matched values shown,
    whatever the config of the test says."""
    monkeypatch.setattr(
        _log_privacy_module, "_flag", lambda config, name: name.endswith("_values")
    )


@pytest.fixture(autouse=True)
def _isolate_live_config_registry() -> Iterator[None]:
    """The log helpers' unscoped fallback reads the configs alive in the process, so
    a config another test left behind must not change what this test's unscoped
    call shows: each test starts with an empty registry. (No ``monkeypatch`` here:
    asking for it this early would delay its undo past the other fixtures'
    teardown.)"""
    saved = (_parked_records._LIVE_CONFIGS, _parked_records._PRIVATE_MODE_CONFIGS)
    _parked_records._LIVE_CONFIGS = _parked_records._WeakIdentityIndex()
    _parked_records._PRIVATE_MODE_CONFIGS = _parked_records._WeakIdentityIndex()
    yield
    _parked_records._LIVE_CONFIGS, _parked_records._PRIVATE_MODE_CONFIGS = saved


@pytest.fixture
def fallbacks_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    """The three fallbacks of the log helpers (strictest live mode, the unscoped
    policy, the value switches) answer as if no config were alive, so a line that a
    config is passed to still follows it while a line that depends on a fallback
    shows the defaults. A pin that must hold without the fallback runs with this."""
    monkeypatch.setattr(_log_privacy_module, "_strictest_live_mode", lambda: "full")
    monkeypatch.setattr(
        _log_privacy_module,
        "_unscoped_privacy",
        lambda: _log_privacy_module.DEFAULT_LOG_PRIVACY,
    )
    monkeypatch.setattr(
        _log_privacy_module, "_every_live_config_shows", lambda name: False
    )


@pytest.fixture(params=["fallbacks on", "fallbacks off"])
def both_fallback_states(request: pytest.FixtureRequest) -> str:
    """Runs the test twice: with the fallbacks and with all three disabled."""
    if request.param == "fallbacks off":
        request.getfixturevalue("fallbacks_disabled")
    return str(request.param)


@pytest.fixture
def strict_unscoped_log_helpers() -> Iterator[None]:
    previous = _parked_records.raise_on_unscoped_log_helpers(True)
    yield
    _parked_records.raise_on_unscoped_log_helpers(previous)


@pytest.fixture
def lenient_unscoped_log_helpers() -> Iterator[None]:
    previous = _parked_records.raise_on_unscoped_log_helpers(False)
    yield
    _parked_records.raise_on_unscoped_log_helpers(previous)
