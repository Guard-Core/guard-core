import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = """
import importlib, json, os, sys
watch = getattr(importlib.import_module(sys.argv[1]), sys.argv[2])
from guard_core.models import SecurityConfig, SyncSecurityConfig
parent_app, child_app = SyncSecurityConfig(), SyncSecurityConfig()
opened = []
watch.report_open(parent_app, opened.append)
read, write = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(read)
    ended, child_opened = [], []
    watch.report_end(parent_app, ended.append)
    watch.report_open(child_app, child_opened.append)
    answer = {"ended": ended, "opened": child_opened, "outages": watch.outages}
    os.write(write, json.dumps(answer).encode())
    os._exit(0)
os.close(write)
child = json.loads(os.read(read, 65536).decode())
os.waitpid(pid, 0)
parent_ended = []
watch.report_end(parent_app, parent_ended.append)
print(json.dumps({"opened": opened, "child": child, "parent_ended": parent_ended}))
"""


@pytest.mark.parametrize(
    ("module", "attribute"),
    [
        ("guard_core.sync.handlers.ratelimit_handler", "_rate_limit_outage"),
        ("guard_core.sync.handlers._behavior_throttle", "_throttle_outage"),
    ],
)
def test_a_forked_child_writes_no_recovery_for_the_parents_outage(
    module: str, attribute: str
) -> None:
    root = Path(__file__).resolve().parents[2]
    done = subprocess.run(
        [sys.executable, "-c", SCRIPT, module, attribute],
        env={**os.environ, "PYTHONPATH": str(root), "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    )
    answer = json.loads(done.stdout)
    parent_outage_id = answer["opened"][0]

    assert answer["child"]["ended"] == []
    assert len(answer["child"]["opened"]) == 1
    assert answer["child"]["opened"][0] != parent_outage_id
    assert answer["child"]["outages"] == 1
    assert answer["parent_ended"] == [parent_outage_id]
