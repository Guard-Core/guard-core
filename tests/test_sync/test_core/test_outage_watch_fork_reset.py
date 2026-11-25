import os
import subprocess
import sys
from pathlib import Path

from guard_core.sync.handlers._redis_outage_watch import OutageWatch

SCRIPT = """
import importlib, os, sys, threading
watch_class = importlib.import_module(sys.argv[1]).OutageWatch
from guard_core.models import SecurityConfig, SyncSecurityConfig
watch = watch_class("fork")
written = []
watch._lock.acquire()
watch._outages._lock.acquire()
pid = os.fork()
if pid == 0:
    code = 1
    try:
        done = threading.Event()

        def report():
            watch.report_open(SyncSecurityConfig(), lambda outage_id: written.append(1))
            done.set()

        threading.Thread(target=report, daemon=True).start()
        code = 0 if done.wait(5) and written == [1] else 2
    finally:
        os._exit(code)
watch._lock.release()
watch._outages._lock.release()
_, status = os.waitpid(pid, 0)
print(os.waitstatus_to_exitcode(status))
"""


def test_a_forked_child_gets_free_locks_in_a_watch() -> None:
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run(
        [
            sys.executable,
            "-W",
            "ignore::DeprecationWarning",
            "-c",
            SCRIPT,
            OutageWatch.__module__,
        ],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )

    assert done.stdout.split() == ["0"]
