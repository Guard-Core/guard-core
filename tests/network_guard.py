import atexit
import ipaddress
import os
import socket
import subprocess
import sys
import tempfile
import traceback
from collections.abc import Callable
from pathlib import Path
from typing import cast
from urllib.parse import urlparse

import pytest

_LOOPBACK_NAMES = frozenset({"localhost", "localhost.localdomain"})
_STACK_FRAMES = 12
_DEFAULT_REDIS_URL = "redis://localhost:6379"
_DEFAULT_REDIS_PORT = 6379
_CHILD_GUARD_DIR = str(Path(__file__).parent / "child_network_guard")
_CHILD_VIOLATIONS_ENV = "GUARD_TESTS_CHILD_VIOLATIONS"


class NetworkAccessError(OSError):
    pass


_violations: list[str] = []
_configured_endpoints: frozenset[tuple[str, int]] = frozenset()
_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex


def _host_is_loopback(host: str) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        address = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped.is_loopback
    return address.is_loopback


def _normalized(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host.split("%", 1)[0]))
    except ValueError:
        return host


def resolve_endpoints(url: str) -> frozenset[tuple[str, int]]:
    parsed = urlparse(url)
    if not parsed.hostname:
        return frozenset()
    port = parsed.port or _DEFAULT_REDIS_PORT
    try:
        infos = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    except OSError:
        return frozenset()
    return frozenset(
        {(_normalized(str(info[4][0])), port) for info in infos}
        | {(_normalized(parsed.hostname), port)}
    )


def configure(redis_url: str) -> None:
    global _configured_endpoints
    _configured_endpoints = resolve_endpoints(redis_url)


_Address = tuple[object, ...] | str | bytes


def is_allowed(family: int, address: _Address) -> bool:
    if family == socket.AF_UNIX:
        return True
    if isinstance(address, tuple) and len(address) >= 2 and isinstance(address[0], str):
        host, port = address[0], address[1]
        if port == _DEFAULT_REDIS_PORT and _host_is_loopback(host):
            # The host Redis is nobody's test: only a REDIS_URL on 6379 opens it.
            return any(p == _DEFAULT_REDIS_PORT for _, p in _configured_endpoints)
        return _host_is_loopback(host) or (_normalized(host), port) in (
            _configured_endpoints
        )
    return False


def _record(address: _Address) -> NetworkAccessError:
    frames = "".join(traceback.format_stack(limit=_STACK_FRAMES + 2)[:-2])
    _violations.append(f"connect to {address!r}\n{frames}")
    return NetworkAccessError(f"tests must not reach the network: {address!r}")


def _guarded_connect(self: socket.socket, address: _Address) -> None:
    if not is_allowed(self.family, address):
        raise _record(address)
    _real_connect(self, address)


def _guarded_connect_ex(self: socket.socket, address: _Address) -> int:
    if not is_allowed(self.family, address):
        raise _record(address)
    return _real_connect_ex(self, address)


def _with_the_child_guard(path: object) -> str:
    return _CHILD_GUARD_DIR + (os.pathsep + str(path) if path else "")


_real_popen_init = cast("Callable[..., None]", subprocess.Popen.__init__)


def _guarded_popen_init(
    self: "subprocess.Popen[bytes]", *args: object, **kwargs: object
) -> None:
    """A child given its own ``env`` would lose the PYTHONPATH the suite set, so an
    interpreter the suite starts that way gets the guard directory put back."""
    command = args[0] if args else kwargs.get("args")
    env = kwargs.get("env")
    if (
        isinstance(command, (list, tuple))
        and command
        and str(command[0]) == sys.executable
        and isinstance(env, dict)
    ):
        kwargs["env"] = {
            **env,
            "PYTHONPATH": _with_the_child_guard(env.get("PYTHONPATH")),
        }
    _real_popen_init(self, *args, **kwargs)


_installer = pytest.MonkeyPatch()


def install() -> None:
    configure(os.getenv("REDIS_URL") or _DEFAULT_REDIS_URL)
    # Not unittest.mock.patch: a test that calls patch.stopall() would lift it.
    _installer.setattr(socket.socket, "connect", _guarded_connect)
    _installer.setattr(socket.socket, "connect_ex", _guarded_connect_ex)
    _guard_every_child_interpreter()


def _guard_every_child_interpreter() -> None:
    """Every interpreter the suite starts loads tests/child_network_guard/
    sitecustomize.py: a child inherits PYTHONPATH (a multiprocessing spawn or
    forkserver child included), and a subprocess given its own env gets the
    directory put back by the Popen hook."""
    handle, record = tempfile.mkstemp(prefix="guard-tests-child-violations-")
    os.close(handle)
    atexit.register(os.unlink, record)
    os.environ[_CHILD_VIOLATIONS_ENV] = record
    os.environ["PYTHONPATH"] = _with_the_child_guard(os.environ.get("PYTHONPATH"))
    _installer.setattr(subprocess.Popen, "__init__", _guarded_popen_init)


def _drain_child_violations() -> list[str]:
    record = os.environ.get(_CHILD_VIOLATIONS_ENV)
    if not record:
        return []
    path = Path(record)
    lines = path.read_text().splitlines()
    path.write_text("")
    return [f"a child process: {line}" for line in lines]


def reset() -> None:
    _violations.clear()
    _drain_child_violations()


def drain() -> list[str]:
    drained = list(_violations) + _drain_child_violations()
    _violations.clear()
    return drained
