import contextlib
import logging
import os
import threading
import weakref
from typing import TYPE_CHECKING, Protocol

from guard_core.sync._utils.sampling import PerApp
from guard_core.sync._utils.sensitive_names import (
    masking_tracebacks,
    redacted_exception_text,
)

if TYPE_CHECKING:
    from guard_core.models import SyncSecurityConfig

_logger = masking_tracebacks(logging.getLogger("guard_core.sync.handlers.cloud"))


class CloudFollower(Protocol):
    def _follow_its_app_to_another_cloud_manager(self) -> None: ...


class _Followers:
    """The checks of one app that hold its manager, each by a weak reference. One
    small lock covers every change of the list and is never held while a follower
    runs, so a registration can never fall between a pruning and its snapshot."""

    def __init__(self) -> None:
        self.refs: list[weakref.ref[CloudFollower]] = []
        self.lock = threading.Lock()

    def clear(self) -> None:
        self.refs.clear()

    def alive_after_pruning(self) -> list[CloudFollower]:
        with self.lock:
            alive = [(ref, ref()) for ref in self.refs]
            self.refs[:] = [ref for ref, follower in alive if follower is not None]
        return [follower for _, follower in alive if follower is not None]


_CLOUD_FOLLOWERS: PerApp[_Followers] = PerApp("cloud_followers", _Followers)


def add_a_follower_of_the_cloud_manager(
    config: "SyncSecurityConfig", follower: CloudFollower
) -> None:
    """A check that holds the app's manager asks to be told when the app moves onto
    another one, so no request has to look. Held weakly, in the order of asking. It
    asks before it reads the manager, so a move that lands between the two is told
    to it and one that landed before is read."""
    followers = _CLOUD_FOLLOWERS.for_app(config)
    with followers.lock:
        followers.refs.append(weakref.ref(follower))


def tell_the_followers_of_the_move(config: "SyncSecurityConfig") -> None:
    """Tell every follower, each in isolation: whatever one raises (an Exception
    or an interrupt) stops none of the others. The first failure is raised once
    all are told and each later one is logged."""
    first: BaseException | None = None
    for follower in _CLOUD_FOLLOWERS.for_app(config).alive_after_pruning():
        try:
            follower._follow_its_app_to_another_cloud_manager()
        except BaseException as e:
            if first is None:
                first = e
            else:
                shown = f"{type(e).__name__}({redacted_exception_text(e)!r})"
                _logger.error(f"A cloud follower failed to follow its app: {shown}")
    if first is not None:
        raise first


def _forget_the_locks_of_the_parent() -> None:
    for followers in _CLOUD_FOLLOWERS.tables():
        followers.lock = threading.Lock()


with contextlib.suppress(AttributeError):
    os.register_at_fork(after_in_child=_forget_the_locks_of_the_parent)
