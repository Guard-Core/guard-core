import gc
import inspect
import logging
import os
import re
import secrets
import sys
import uuid
from collections.abc import AsyncGenerator, Callable, Generator, Iterator, Sequence
from importlib.machinery import ModuleSpec
from pathlib import Path
from types import FrameType, ModuleType
from typing import TYPE_CHECKING, Any, Protocol, TypeVar, cast
from unittest.mock import AsyncMock, MagicMock, patch
from urllib.parse import parse_qsl

import pytest
from guard_agent.models import AgentConfig, SecurityEvent, SecurityMetric
from pytest import TempPathFactory

from guard_core import _parked_records
from guard_core import _staged_defaults as _staged_defaults_module
from guard_core._utils import body_reader
from guard_core._utils import detection_scan as _detection_scan_module
from guard_core._utils import ip_extraction as _ip_extraction_module
from guard_core._utils import log_privacy as _log_privacy_module
from guard_core._utils import rule_attribution as _rule_attribution_module
from guard_core._utils.sampling import PerApp, WarnedKeys
from guard_core.core.checks import _strike_forget as _strike_forget_module
from guard_core.core.checks.implementations import (
    emergency_mode as _emergency_mode_module,
)
from guard_core.core.checks.implementations import (
    suspicious_activity as _suspicious_activity_module,
)
from guard_core.core.events import logfire_handler as _logfire_handler_module
from guard_core.core.events import otel_handler as _otel_handler_module
from guard_core.core.initialization import (
    _handler_initializer_steps as _handler_initializer_steps_module,
)
from guard_core.handlers import _behavior_throttle as _behavior_throttle_module
from guard_core.handlers import _cloud_followers as _cloud_followers_module
from guard_core.handlers import cloud_handler as _cloud_module
from guard_core.handlers import dynamic_rule_handler as _dynamic_rule_module
from guard_core.handlers import ipban_handler as _ipban_module
from guard_core.handlers import ratelimit_handler as _ratelimit_module
from guard_core.handlers import security_headers_handler as _security_headers_module
from guard_core.handlers import suspatterns_handler as _suspatterns_module
from guard_core.handlers.cloud_handler import (
    _ALL_PROVIDERS,
    CloudManager,
    cloud_handler,
)
from guard_core.handlers.dynamic_rule_handler import DynamicRuleManager
from guard_core.handlers.ipban_handler import IPBanManager
from guard_core.handlers.ipinfo_handler import IPInfoManager
from guard_core.handlers.redis_handler import RedisManager
from guard_core.handlers.security_headers_handler import SecurityHeadersManager
from guard_core.handlers.suspatterns_handler import (
    _LEGACY_DETECTION_STATE,
    SusPatternsManager,
    sus_patterns_handler,
)
from guard_core.models import SecurityConfig
from guard_core.protocols.request_protocol import RequestState
from guard_core.sync.core.checks import _strike_forget as _sync_strike_forget_module
from guard_core.sync.handlers import ipban_handler as _sync_ipban_module
from guard_core.sync.handlers import suspatterns_handler as _sync_suspatterns_module
from guard_core.sync.protocols.request_protocol import SyncGuardRequest
from tests import network_guard, singleton_shadow_guard, thread_guard
from tests.engine_redis_commands import unwatch_all_engine_commands

if TYPE_CHECKING:
    from tests.live_smoke.driver import ScenarioContext, Stack


class _AlreadyLogged(PerApp[WarnedKeys]):
    """Every changed default already logged, so a test config logs none, until a
    test calls ``clear()`` (as it would on the process-wide set of v4.4.0 trees)."""

    def __init__(self, kind: str, table_type: type[WarnedKeys]) -> None:
        super().__init__(kind, table_type)
        self._silenced = True

    def clear(self) -> None:
        self._silenced = False
        super().clear()

    def for_app(self, config: object) -> WarnedKeys:
        if self._silenced:
            return WarnedKeys(_staged_defaults_module.FLIP_IDS)
        return super().for_app(config)


network_guard.install()
thread_guard.install()
_suspatterns_module._legacy_detection_warned = True
_staged_defaults_module._default_prefix_warned = True
_staged_defaults_module._changed_defaults_logged = _AlreadyLogged(
    "changed_defaults", WarnedKeys
)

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


GUARD_TESTS_GC_PER_TEST = os.getenv("GUARD_TESTS_GC_PER_TEST") == "1"
_MAX_TEST_SECONDS_ENV = "GUARD_TESTS_MAX_TEST_SECONDS"
_TEST_NODE_DURATIONS: dict[str, float] = {}

_TESTS_DIR = Path(__file__).parent
_TEST_AGENT_DIR = _TESTS_DIR / "test_agent"
_TEST_SUS_PATTERNS_DIR = _TESTS_DIR / "test_sus_patterns"
_TEST_CLOUD_IPS_DIR = _TESTS_DIR / "test_cloud_ips"
_TEST_UTILS_DIR = _TESTS_DIR / "test_utils"
_CLOUD_IP_REDIS_PREFIX = f"{REDIS_PREFIX}cloud_ip_isolation:{uuid.uuid4().hex}:"


def _guard_core_logger_names() -> list[str]:
    return [
        name
        for name, obj in logging.Logger.manager.loggerDict.items()
        if isinstance(obj, logging.Logger)
        and (name == "guard_core" or name.startswith("guard_core."))
    ]


@pytest.fixture(scope="session", autouse=True)
def _engine_default_redis_url_follows_redis_url() -> None:
    # A SecurityConfig built without redis_url falls back to the suite Redis
    # (6538): the network guard refuses every loopback form of port 6379.
    # The WSGI form is a class of its own with its own copy of each field.
    for config_class in (SecurityConfig, SecurityConfig[SyncGuardRequest]):
        config_class.model_fields["redis_url"].default = REDIS_URL
        config_class.model_rebuild(force=True)


@pytest.fixture(autouse=True)
def _no_outbound_network() -> Iterator[None]:
    network_guard.reset()
    yield
    violations = network_guard.drain()
    assert not violations, "test reached the network:\n" + "\n".join(violations)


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
def _isolate_detection_singleton() -> Iterator[None]:
    handler = _suspatterns_module.sus_patterns_handler
    saved_state = handler._detection_state
    saved_instance = SusPatternsManager._instance
    saved_config = SusPatternsManager._config
    saved_global = _suspatterns_module.sus_patterns_handler
    saved_sensitive_headers_union = SusPatternsManager._sensitive_headers_union
    saved_sensitive_params_union = SusPatternsManager._sensitive_params_union
    saved_sensitive_body_fields_union = SusPatternsManager._sensitive_body_fields_union
    _suspatterns_module._APP_PATTERN_MANAGERS.forget_default()
    yield
    _suspatterns_module._APP_PATTERN_MANAGERS.forget_default()
    handler._detection_state = saved_state
    SusPatternsManager._instance = saved_instance
    SusPatternsManager._config = saved_config
    _suspatterns_module.sus_patterns_handler = saved_global
    SusPatternsManager._sensitive_headers_union = saved_sensitive_headers_union
    SusPatternsManager._sensitive_params_union = saved_sensitive_params_union
    SusPatternsManager._sensitive_body_fields_union = saved_sensitive_body_fields_union


_DEFAULT_APP_PATTERN_FIELDS = (
    "_config",
    "_sensitive_headers_union",
    "_sensitive_params_union",
    "_sensitive_body_fields_union",
)
_DEFAULT_HANDLER_FIELDS = ("_detection_state", "redis_handler", "agent_handler")
_DEFAULT_APP_STATE = (
    (_suspatterns_module.sus_patterns_handler, _DEFAULT_HANDLER_FIELDS),
    (_suspatterns_module.SusPatternsManager, _DEFAULT_APP_PATTERN_FIELDS),
    (_ipban_module.ip_ban_manager, ("config",)),
    (_sync_suspatterns_module.sus_patterns_handler, _DEFAULT_HANDLER_FIELDS),
    (_sync_suspatterns_module.SusPatternsManager, _DEFAULT_APP_PATTERN_FIELDS),
    (_sync_ipban_module.ip_ban_manager, ("config",)),
)


def _default_app_state() -> list[object]:
    return [
        getattr(owner, name) for owner, names in _DEFAULT_APP_STATE for name in names
    ]


_PRISTINE_DEFAULT_APP_STATE = _default_app_state()


@pytest.fixture(autouse=True)
def _restore_default_app_state() -> Iterator[None]:
    # Autouse in the root conftest, so it wraps every test of both trees and
    # finalizes after the file-level fixtures, which re-save a state the test
    # already configured (a `manager` fixture after an autouse `configure`) and
    # put it back after the per-tree teardown hooks have run.
    yield
    values = iter(_PRISTINE_DEFAULT_APP_STATE)
    for owner, names in _DEFAULT_APP_STATE:
        for name in names:
            setattr(owner, name, next(values))


@pytest.fixture(autouse=True)
def _isolate_strike_registry() -> Iterator[None]:
    # A test that records a strike against a Mock middleware leaves it in the
    # weak registry until the cyclic collector runs, and on Python 3.14 that is
    # after a later test asks every registered middleware to forget a category.
    yield
    _strike_forget_module._registered.clear()
    _sync_strike_forget_module._registered.clear()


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
    from guard_core.handlers.cloud_ip_stores import InMemoryCloudIpStore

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
    _cloud_module._GRACE_CLOCKS.clear()
    _cloud_followers_module._CLOUD_FOLLOWERS.clear()
    _behavior_throttle_module._throttle_outage.reset()
    _ratelimit_module._rate_limit_outage.reset()
    cloud_handler._range_failures = 0
    cloud_handler._range_retry_at = None
    cloud_handler._corrupt_cache_warned_at.clear()
    cloud_handler._forget_the_switch_state_of_the_parent()
    cloud_handler._switch_failures = 0
    cloud_handler._switch_retry_at = 0.0
    cloud_handler._switch_retry_store = None
    cloud_handler.store_switched = False
    _cloud_module._APP_CLOUD_MANAGERS.forget_default()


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


async def _reset_dynamic_rule_manager() -> None:
    bound = [
        manager
        for ref in list(_APP_RULE_MANAGERS_OWN._entries.values())
        if (manager := ref()) is not None
    ]
    for instance in [DynamicRuleManager._instance, *bound]:
        if instance is not None:
            if instance.update_task:
                await instance.stop()
            instance.agent_handler = None
            instance.redis_handler = None
    DynamicRuleManager._instance = None
    _dynamic_rule_module._APP_RULE_MANAGERS.forget_default()


async def _reset_redis_manager() -> None:
    instance = RedisManager._instance
    if instance is not None:
        await instance.close()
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


async def _reset_security_headers_manager() -> None:
    SecurityHeadersManager._instance = _ORIGINAL_SECURITY_HEADERS_MANAGER
    _security_headers_module.security_headers_manager = (
        _ORIGINAL_SECURITY_HEADERS_MANAGER
    )
    await _ORIGINAL_SECURITY_HEADERS_MANAGER.reset()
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


def _split_query_from_path(path: str) -> tuple[str, str]:
    path_only, _, query = path.partition("?")
    return path_only, query


def _parse_query_params(query: str) -> dict[str, str]:
    return dict(parse_qsl(query, keep_blank_values=True))


class _HasRequestState(Protocol):
    @property
    def state(self) -> RequestState: ...


_R = TypeVar("_R", bound=_HasRequestState)


def declare_route(request: _R, template: str) -> _R:
    request.state.guard_route_template = template
    return request


class MockGuardRequest:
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
        path_only, query = _split_query_from_path(path)
        self._url_path = path_only
        self._query_params = (
            query_params if query_params is not None else _parse_query_params(query)
        )
        self._body = body_content
        self._state = MockState()
        self._scope = scope or {}

    @property
    def url_path(self) -> str:
        return self._url_path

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

    async def body(self) -> bytes:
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


@pytest.fixture(autouse=True)
async def reset_state() -> AsyncGenerator[None, None]:
    _reset_untrusted_forwarded_for_tracking()
    _reset_ip_ban_manager()
    _reset_cloud_handler()
    _reset_detection_scan_budgets()
    await _reset_security_headers_manager()
    _reset_ipinfo_manager()

    yield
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
    _staged_defaults_module._default_prefix_warned = True
    _staged_defaults_module._changed_defaults_logged = _AlreadyLogged(
        "changed_defaults", WarnedKeys
    )

    _reset_ip_ban_manager()
    _reset_cloud_handler()
    _reset_detection_scan_budgets()
    await _reset_security_headers_manager()
    await _reset_dynamic_rule_manager()


@pytest.fixture
def security_config() -> SecurityConfig:
    return SecurityConfig(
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
def security_config_redis(ipinfo_db_path: Path) -> SecurityConfig:
    return SecurityConfig(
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


@pytest.fixture(autouse=True)
async def redis_cleanup() -> AsyncGenerator[None, None]:
    config = SecurityConfig(
        redis_url=REDIS_URL,
        redis_prefix=REDIS_PREFIX,
    )
    redis_handler = RedisManager(config)
    await redis_handler.initialize()
    try:
        await redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        await redis_handler.close()
    yield
    redis_handler = RedisManager(config)
    await redis_handler.initialize()
    try:
        await redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        await redis_handler.close()


@pytest.fixture(autouse=True)
def _collect_garbage_after_test() -> Iterator[None]:
    yield
    if GUARD_TESTS_GC_PER_TEST:
        gc.collect()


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

    mock_agent_handler = AsyncMock()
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
            "guard_core.handlers.behavior_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.cloud_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.dynamic_rule_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.decorators.base.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.ipban_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.ipinfo_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.ratelimit_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.redis_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.handlers.suspatterns_handler.SecurityEvent",
            SecurityEvent,
            create=True,
        ),
        patch(
            "guard_core.utils.SecurityEvent",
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
            "guard_core.handlers.redis_handler.RedisManager.initialize",
            new_callable=AsyncMock,
        ),
        patch(
            "guard_core.handlers.ipinfo_handler.IPInfoManager.__new__"
        ) as mock_ipinfo,
        patch("guard_core.handlers.cloud_handler.CloudManager.__new__") as mock_cloud,
    ):
        mock_ipinfo_instance = MagicMock()
        mock_ipinfo.return_value = mock_ipinfo_instance

        mock_cloud_instance = MagicMock()
        mock_cloud.return_value = mock_cloud_instance
        yield


@pytest.fixture
def config() -> SecurityConfig:
    return SecurityConfig(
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
def mock_agent_handler() -> AsyncMock:
    handler = AsyncMock()
    handler.get_dynamic_rules = AsyncMock(return_value=None)
    handler.send_event = AsyncMock()
    return handler


@pytest.fixture
def mock_redis_handler() -> AsyncMock:
    return AsyncMock()


@pytest.fixture
def security_config_with_detection() -> SecurityConfig:
    return SecurityConfig(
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
async def sus_patterns_manager_with_detection(
    security_config_with_detection: SecurityConfig,
) -> AsyncGenerator[SusPatternsManager, None]:
    original_instance = SusPatternsManager._instance
    original_config = SusPatternsManager._config

    SusPatternsManager._instance = None
    SusPatternsManager._config = None

    manager = SusPatternsManager(security_config_with_detection)

    yield manager

    await manager.reset()

    SusPatternsManager._instance = original_instance
    SusPatternsManager._config = original_config


@pytest.fixture(autouse=True)
async def reset_sus_patterns(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[None, None]:
    if not request.path.is_relative_to(_TEST_SUS_PATTERNS_DIR):
        yield
        return

    original_instance = SusPatternsManager._instance
    original_config = SusPatternsManager._config

    original_patterns = None
    original_custom_patterns: set[str] = set()
    if original_instance:
        original_patterns = original_instance.patterns.copy()
        original_custom_patterns = original_instance.custom_patterns.copy()

    yield

    if SusPatternsManager._instance:
        await SusPatternsManager._instance.reset()

    SusPatternsManager._instance = original_instance
    SusPatternsManager._config = original_config

    if original_instance and original_patterns:
        original_instance.patterns = original_patterns
        original_instance.custom_patterns = original_custom_patterns


@pytest.fixture
def security_config_redis_isolated_prefix(ipinfo_db_path: Path) -> SecurityConfig:
    return SecurityConfig(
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


async def _flush_cloud_ip_redis_namespace() -> None:
    config = SecurityConfig(redis_url=REDIS_URL, redis_prefix=_CLOUD_IP_REDIS_PREFIX)
    redis_handler = RedisManager(config)
    await redis_handler.initialize()
    try:
        await redis_handler.delete_pattern("*")
    except Exception:
        pass
    finally:
        await redis_handler.close()


@pytest.fixture(autouse=True)
async def cloud_ip_redis_isolation(
    request: pytest.FixtureRequest,
) -> AsyncGenerator[None, None]:
    if not request.path.is_relative_to(_TEST_CLOUD_IPS_DIR):
        yield
        return
    await _flush_cloud_ip_redis_namespace()
    yield
    await _flush_cloud_ip_redis_namespace()


@pytest.fixture(autouse=True)
def _zero_straddle_overlap_by_default(
    request: pytest.FixtureRequest,
) -> Generator[Any, Any, Any]:
    if not request.path.is_relative_to(_TEST_UTILS_DIR):
        yield
        return

    async def _zero_overlap(*, patterns: object = None) -> int:
        return 0

    with patch.object(body_reader, "_straddle_overlap_bytes", _zero_overlap):
        yield


def _check_live_smoke_preconditions(stack_dir: Path) -> None:
    baseline = os.environ.get("LIVE_SMOKE_BASELINE")
    wheels = list((stack_dir / "wheels").glob("guard_core-*.whl"))
    if not baseline and not wheels:
        pytest.fail(
            "no guard-core wheel in tests/live_smoke/stack/wheels/; run "
            "`uv build --wheel --out-dir tests/live_smoke/stack/wheels` first, "
            "or set LIVE_SMOKE_BASELINE=<fastapi-guard tag> and run "
            "`python tests/live_smoke/fetch_example_app.py` to test a released "
            "version instead. See `make live-smoke`.",
            pytrace=False,
        )
    if not (stack_dir / "app" / "security.py").is_file():
        pytest.fail(
            "tests/live_smoke/stack/app/ is missing; run "
            "`python tests/live_smoke/fetch_example_app.py` then "
            "`python tests/live_smoke/patch_example_config.py` first. "
            "See `make live-smoke`.",
            pytrace=False,
        )


@pytest.fixture(scope="session")
def stack() -> "Iterator[Stack]":
    from tests.live_smoke.driver import STACK_DIR, Stack

    _check_live_smoke_preconditions(STACK_DIR)
    instance = Stack()
    instance.up()
    try:
        yield instance
    finally:
        instance.down()


@pytest.fixture(scope="session")
def scenario_context(stack: "Stack") -> "Iterator[ScenarioContext]":
    from tests.live_smoke.driver import (
        ScenarioContext,
        make_agent_client,
        make_http_client,
        make_otlp_client,
        make_redis_client,
    )

    client = make_http_client()
    agent = make_agent_client()
    redis_client = make_redis_client()
    otlp = make_otlp_client()
    try:
        yield ScenarioContext(
            stack=stack, client=client, agent=agent, redis=redis_client, otlp=otlp
        )
    finally:
        client.close()
        agent.close()
        redis_client.close()
        otlp.close()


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


def pytest_runtest_makereport(item: pytest.Item, call: pytest.CallInfo[None]) -> None:
    _TEST_NODE_DURATIONS[item.nodeid] = (
        _TEST_NODE_DURATIONS.get(item.nodeid, 0.0) + call.duration
    )


def _test_duration_offenders(ceiling: float) -> list[tuple[float, str]]:
    return sorted(
        (
            (duration, nodeid)
            for nodeid, duration in _TEST_NODE_DURATIONS.items()
            if duration > ceiling
        ),
        key=lambda offender: (-offender[0], offender[1]),
    )


def _enforce_test_duration_ceiling(session: pytest.Session) -> None:
    ceiling_raw = os.getenv(_MAX_TEST_SECONDS_ENV)
    if ceiling_raw is None:
        return
    ceiling = float(ceiling_raw)
    offenders = _test_duration_offenders(ceiling)
    if not offenders:
        return
    session.exitstatus = pytest.ExitCode.TESTS_FAILED
    print(
        f"\n{len(offenders)} test(s) exceeded the {ceiling:g}s "
        f"{_MAX_TEST_SECONDS_ENV} ceiling:"
    )
    for duration, nodeid in offenders:
        print(f"  {duration:.2f}s  {nodeid}")


pytest_runtest_setup = singleton_shadow_guard.pytest_runtest_setup
pytest_runtest_teardown = singleton_shadow_guard.pytest_runtest_teardown

_ASYNC_CONFTEST = Path(__file__).resolve()
_SYNC_CONFTEST = _ASYNC_CONFTEST.parent / "test_sync" / "conftest.py"


def _location(fixture: Callable[..., object]) -> str:
    func = inspect.unwrap(getattr(fixture, "_get_wrapped_function", lambda: fixture)())
    return f"{inspect.getsourcefile(func)}:{func.__code__.co_firstlineno}"


@pytest.hookimpl(tryfirst=True)
def pytest_fixture_setup(
    fixturedef: pytest.FixtureDef[Any], request: pytest.FixtureRequest
) -> None:
    if not request.node.path.is_relative_to(_SYNC_CONFTEST.parent):
        return
    resolved = _location(fixturedef.func)
    if not resolved.startswith(f"{_ASYNC_CONFTEST}:"):
        return
    sync_conftest = next(
        (
            plugin
            for plugin in request.config.pluginmanager.get_plugins()
            if Path(getattr(plugin, "__file__", "") or "").resolve() == _SYNC_CONFTEST
        ),
        None,
    )
    sync_fixture = getattr(sync_conftest, fixturedef.argname, None)
    if sync_fixture is None:
        return
    pytest.fail(
        f"{request.node.nodeid} is a sync test but fixture '{fixturedef.argname}' "
        f"resolved to the async one at {resolved}, not to the sync one at "
        f"{_location(sync_fixture)}. pytest 9 binds conftest fixtures to a "
        "Directory node, so a tests/test_sync file collected after an async "
        "file inherits the async fixture. List every tests/test_sync file "
        "after all async files, contiguously.",
        pytrace=False,
    )


def _is_sync_tree_arg(arg: str, invocation_dir: Path) -> bool:
    path = (invocation_dir / arg.partition("::")[0]).resolve()
    return path.is_relative_to(_SYNC_CONFTEST.parent)


def _order_sync_tree_args_last(config: pytest.Config) -> None:
    invocation_dir = config.invocation_params.dir
    sync_args = [a for a in config.args if _is_sync_tree_arg(a, invocation_dir)]
    async_args = [a for a in config.args if a not in sync_args]
    config.args[:] = async_args + sync_args


def pytest_configure(config: pytest.Config) -> None:
    _order_sync_tree_args_last(config)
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
    _enforce_test_duration_ceiling(session)
    singleton_shadow_guard.fail_the_session_on_leaks(session)
    thread_guard.stop_the_shared_regex_pools()
    leaked = thread_guard.leaked_threads()
    if leaked:
        sys.stderr.write(f"\nthreads the tests left running: {leaked}\n")
        session.exitstatus = pytest.ExitCode.TESTS_FAILED


@pytest.fixture(scope="session", autouse=True)
def _subprocesses_import_the_tree_under_test() -> Iterator[None]:
    # a child python started by a test finds guard_core through sys.path[0] of its
    # script, which is not the tree under test: without this it imports whatever
    # copy the interpreter has installed and replays the corpus against that
    root = str(Path(__file__).resolve().parent.parent)
    previous = os.environ.get("PYTHONPATH")
    os.environ["PYTHONPATH"] = root if not previous else root + os.pathsep + previous
    yield
    if previous is None:
        os.environ.pop("PYTHONPATH", None)
    else:
        os.environ["PYTHONPATH"] = previous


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
