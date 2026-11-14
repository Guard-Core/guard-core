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
    prepared, serving = Mock(), Mock()
    prepare = Mock(return_value=prepared)
    monkeypatch.setitem(
        sys.modules,
        imported,
        SimpleNamespace(
            prepare_switch_to_assigned_cloud_ip_store=prepare,
            switch_to_assigned_cloud_ip_store=serving,
        ),
    )
    monkeypatch.delitem(sys.modules, never_imported, raising=False)
    config, store = SyncSecurityConfig(), object()

    switch_serving_apps_to_assigned_cloud_ip_store(config, store)

    prepare.assert_called_once_with(config, store)
    serving.assert_called_once_with(config, store, prepared)
    assert never_imported not in sys.modules


def test_the_store_is_resolved_before_the_field_is_assigned_and_the_switch_follows(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    order: list[str] = []
    monkeypatch.setitem(
        sys.modules,
        ASYNC_SWITCH,
        SimpleNamespace(
            prepare_switch_to_assigned_cloud_ip_store=lambda config, store: (
                order.append("prepare")
            ),
            switch_to_assigned_cloud_ip_store=lambda config, store, prepared: (
                order.append("switch")
            ),
        ),
    )
    monkeypatch.delitem(sys.modules, SYNC_SWITCH, raising=False)

    switch_serving_apps_to_assigned_cloud_ip_store(
        SyncSecurityConfig(), object(), lambda: order.append("assign")
    )

    assert order == ["prepare", "assign", "switch"]
