import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from guard_core._cloud_store_assignment import (
    switch_serving_apps_to_assigned_cloud_ip_store,
)
from guard_core.models import SyncSecurityConfig

ASYNC_SWITCH = "guard_core." + "handlers._cloud_store_switch"
SYNC_SWITCH = "guard_core." + "sync.handlers._cloud_store_switch"


@pytest.mark.parametrize(
    ("imported", "never_imported"),
    [(ASYNC_SWITCH, SYNC_SWITCH), (SYNC_SWITCH, ASYNC_SWITCH)],
)
def test_only_the_tree_that_was_imported_switches_its_serving_apps(
    monkeypatch: pytest.MonkeyPatch, imported: str, never_imported: str
) -> None:
    serving = Mock()
    monkeypatch.setitem(
        sys.modules,
        imported,
        SimpleNamespace(switch_to_assigned_cloud_ip_store=serving),
    )
    monkeypatch.delitem(sys.modules, never_imported, raising=False)
    config, store = SyncSecurityConfig(), object()

    switch_serving_apps_to_assigned_cloud_ip_store(config, store)

    serving.assert_called_once_with(config, store)
    assert never_imported not in sys.modules
