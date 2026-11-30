"""The registry of the shared telemetry globals is one hand-kept module that both trees
import, not a module the generator copies per tree (LEDGER 6.1375, DESIGN-A2)."""

import importlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHARED = ROOT / "guard_core" / "_shared_telemetry_users.py"


def test_the_shared_module_is_skipped_by_the_generator_and_has_no_sync_copy() -> None:
    unasync = (ROOT / "scripts" / "unasync.py").read_text(encoding="utf-8")
    assert '"_shared_telemetry_users.py"' in unasync
    assert "Hand-kept" in SHARED.read_text(encoding="utf-8")
    assert not (ROOT / "guard_core" / "sync" / "_shared_telemetry_users.py").exists()


def test_both_trees_hold_the_same_registry_and_the_same_lock() -> None:
    shared = importlib.import_module("guard_core._shared_telemetry_users")
    pairs = (
        ("otel_handler", "_SHARED_TRACER_PROVIDERS", shared.SHARED_TRACER_PROVIDER),
        ("otel_handler", "_SHARED_METER_PROVIDERS", shared.SHARED_METER_PROVIDER),
        ("otel_handler", "_shared_lock", shared.SHARED_TELEMETRY_LOCK),
        ("logfire_handler", "_configure_lock", shared.SHARED_TELEMETRY_LOCK),
        ("logfire_handler", "_guard_config_users", shared.LOGFIRE_CONFIG_USERS),
    )
    for module, name, expected in pairs:
        for tree in ("guard_core.core.events", "guard_core.sync.core.events"):
            held = getattr(importlib.import_module(f"{tree}.{module}"), name)
            assert held is expected, (tree, module, name)
