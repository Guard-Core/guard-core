import json
import multiprocessing
import os
import subprocess
import sys
from pathlib import Path

from tests import network_guard

_DOCUMENTATION_ADDRESS = ("192.0.2.1", 443)
_CONNECT = (
    "import socket, sys\n"
    "s = socket.socket()\n"
    "s.settimeout(1)\n"
    f"try:\n    s.connect({_DOCUMENTATION_ADDRESS!r})\n"
    "except OSError as error:\n    print(type(error).__name__)\n"
    "    sys.exit(0)\n"
    "print('connected')\n"
)


def _connect_in_a_spawn_child(queue: "multiprocessing.queues.Queue[str]") -> None:
    import socket

    sock = socket.socket()
    sock.settimeout(1)
    try:
        sock.connect(_DOCUMENTATION_ADDRESS)
    except OSError as error:
        queue.put(type(error).__name__)
    else:
        queue.put("connected")


def _planted_connect_reaches_the_guard(run: "subprocess.CompletedProcess[str]") -> None:
    assert run.returncode == 0, run.stderr
    assert run.stdout.strip() == "ConnectionRefusedError"
    refused = network_guard.drain()
    assert len(refused) == 1 and "192.0.2.1" in refused[0], refused


def test_a_subprocess_child_cannot_connect_off_the_machine() -> None:
    run = subprocess.run(
        [sys.executable, "-c", _CONNECT], capture_output=True, text=True, timeout=60
    )
    _planted_connect_reaches_the_guard(run)


def test_a_subprocess_child_with_its_own_env_cannot_connect_off_the_machine() -> None:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    run = subprocess.run(
        [sys.executable, "-c", _CONNECT],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    _planted_connect_reaches_the_guard(run)


def test_a_multiprocessing_spawn_child_cannot_connect_off_the_machine() -> None:
    context = multiprocessing.get_context("spawn")
    queue: multiprocessing.queues.Queue[str] = context.Queue()
    child = context.Process(target=_connect_in_a_spawn_child, args=(queue,))
    child.start()
    outcome = queue.get(timeout=60)
    child.join(timeout=60)
    assert not child.is_alive(), child.name
    assert outcome == "ConnectionRefusedError"
    refused = network_guard.drain()
    assert len(refused) == 1 and "192.0.2.1" in refused[0], refused


def test_a_child_may_connect_to_loopback_and_imports_nothing_more_than_the_guard() -> (
    None
):
    code = (
        "import json, socket, sys\n"
        "server = socket.socket()\n"
        "server.bind(('127.0.0.1', 0))\n"
        "server.listen(1)\n"
        "client = socket.socket()\n"
        "client.connect(server.getsockname())\n"
        "print(json.dumps(sorted(sys.modules)))\n"
    )
    guarded = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=60
    )
    assert guarded.returncode == 0, guarded.stderr
    assert network_guard.drain() == []
    own_dir = str(Path(network_guard.__file__).parent / "child_network_guard")
    rest = [p for p in os.environ["PYTHONPATH"].split(os.pathsep) if p != own_dir]
    unguarded = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=60,
        env={**os.environ, "PYTHONPATH": os.pathsep.join(rest)},
    )
    assert unguarded.returncode == 0, unguarded.stderr
    extra = set(json.loads(guarded.stdout)) - set(json.loads(unguarded.stdout))
    assert extra <= {"sitecustomize"}
