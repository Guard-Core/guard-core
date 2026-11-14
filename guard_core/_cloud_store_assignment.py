import sys
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from guard_core._security_config_fields import RequestT
    from guard_core.models import SecurityConfig

_SWITCH_MODULES = (
    "guard_core.handlers._cloud_store_switch",
    "guard_core.sync.handlers._cloud_store_switch",
)


def switch_serving_apps_to_assigned_cloud_ip_store(
    config: "SecurityConfig[RequestT]",
    store: object,
    assign: Callable[[], None] | None = None,
) -> None:
    """The manager that serves this config lives in the async or the sync tree;
    a tree that was never imported serves no app. The store is resolved first,
    which may raise, then ``assign`` stores it in the field, then the managers
    switch: a store that cannot be built changes neither field nor manager."""
    modules = list(filter(None, map(sys.modules.get, _SWITCH_MODULES)))
    prepared = [
        (module, module.prepare_switch_to_assigned_cloud_ip_store(config, store))
        for module in modules
    ]
    if assign is not None:
        assign()
    for module, switch in prepared:
        module.switch_to_assigned_cloud_ip_store(config, store, switch)
