"""Refuse every non-loopback connect in a child interpreter of the test suite.

The suite puts this directory first on PYTHONPATH (tests/network_guard.py), so every
interpreter it starts, subprocess or multiprocessing spawn alike, loads this module
at startup. It uses only ``sys`` and ``os`` (both loaded before it runs) and an
audit hook, so a child imports nothing it would not import without it. A refused
connect is also written to the file named by GUARD_TESTS_CHILD_VIOLATIONS, so the
test that started the child fails by name even when the child swallows the error.
It then runs the next ``sitecustomize`` on the path, which this one shadows.
"""

import os
import sys

_LOOPBACK_NAMES = ("localhost", "localhost.localdomain", "::1")
_LOOPBACK_PREFIXES = ("127.", "::ffff:127.")


def _is_loopback(host: str) -> bool:
    return host in _LOOPBACK_NAMES or host.startswith(_LOOPBACK_PREFIXES)


def _refuse_non_loopback_connect(event: str, args: tuple[object, ...]) -> None:
    if event != "socket.connect":
        return
    address = args[1]
    if not (isinstance(address, tuple) and address and isinstance(address[0], str)):
        return
    if _is_loopback(address[0]):
        return
    record = os.environ.get("GUARD_TESTS_CHILD_VIOLATIONS")
    if record:
        with open(record, "a") as violations:
            violations.write(f"pid {os.getpid()} connect to {address!r}\n")
    raise ConnectionRefusedError(f"tests must not reach the network: {address!r}")


def _run_the_shadowed_sitecustomize() -> None:
    here = os.path.dirname(os.path.abspath(__file__))
    for entry in sys.path:
        folder = os.path.abspath(entry or ".")
        if folder == here:
            continue
        candidate = os.path.join(folder, "sitecustomize.py")
        if os.path.isfile(candidate):
            with open(candidate) as source:
                code = compile(source.read(), candidate, "exec")
            exec(code, {"__name__": "sitecustomize", "__file__": candidate})
            return


sys.addaudithook(_refuse_non_loopback_connect)
_run_the_shadowed_sitecustomize()
