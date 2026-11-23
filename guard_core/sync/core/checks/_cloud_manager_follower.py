from typing import TYPE_CHECKING

from guard_core.models import SyncSecurityConfig

if TYPE_CHECKING:
    from guard_core.sync.handlers.cloud_handler import CloudManager


class CloudManagerFollower:
    """A check that holds the cloud manager of its app. An assigned
    ``cloud_ip_store`` can move the app onto another manager, and the move is
    pushed to the check, so no request looks. The check asks to be told before it
    reads the manager and reads again after taking it, so a move that lands between
    the steps is never lost. A handler assigned on the check by hand is never
    replaced."""

    config: SyncSecurityConfig
    cloud_handler: "CloudManager"
    _followed: "CloudManager | None" = None

    def _follow_the_cloud_manager(self) -> None:
        from guard_core.sync.handlers._cloud_followers import (
            add_a_follower_of_the_cloud_manager,
        )

        add_a_follower_of_the_cloud_manager(self.config, self)
        self._follow_its_app_to_another_cloud_manager()

    def _follow_its_app_to_another_cloud_manager(self) -> None:
        from guard_core.sync.handlers.cloud_handler import cloud_handler_for

        while vars(self).get("cloud_handler") is self._followed:
            manager = cloud_handler_for(self.config)
            self.cloud_handler = self._followed = manager
            if cloud_handler_for(self.config) is manager:
                return
