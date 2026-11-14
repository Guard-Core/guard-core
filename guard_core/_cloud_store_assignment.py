import sys
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from guard_core._security_config_fields import RequestT
    from guard_core.models import SecurityConfig

_SWITCH_MODULES = (
    "guard_core.handlers._cloud_store_switch",
    "guard_core.sync.handlers._cloud_store_switch",
)


def switch_serving_apps_to_assigned_cloud_ip_store(
    config: "SecurityConfig[RequestT]", store: object
) -> None:
    """The manager that serves this config lives in the async or the sync tree;
    a tree that was never imported serves no app."""
    for name in _SWITCH_MODULES:
        module = sys.modules.get(name)
        if module is not None:
            module.switch_to_assigned_cloud_ip_store(config, store)
