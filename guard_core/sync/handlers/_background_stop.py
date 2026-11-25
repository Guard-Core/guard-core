import contextvars
import inspect
import threading
import weakref
from collections.abc import Callable, Iterator
from typing import Protocol

Stop = Callable[[], None]


class BackgroundUsers:
    """The stop callbacks a Redis client awaits before it closes. A bound method is
    held through its owner weakly, so a module-held client never keeps the app that
    registered it alive; a plain function stays strong."""

    def __init__(self) -> None:
        self._refs: list[Callable[[], Stop | None]] = []

    def add(self, stop: Stop) -> None:
        if stop in self:
            return
        if inspect.ismethod(stop):
            self._refs.append(weakref.WeakMethod(stop))
        else:
            self._refs.append(lambda: stop)

    def __iter__(self) -> Iterator[Stop]:
        live = [(ref, ref()) for ref in self._refs]
        self._refs = [ref for ref, stop in live if stop is not None]
        return iter([stop for _, stop in live if stop is not None])

    def __contains__(self, stop: object) -> bool:
        return any(stop == kept for kept in self)


def stop_before_redis_closes(redis_handler: object, stop: Callable[[], None]) -> None:
    # The class is asked, not the instance: a mock answers every attribute, and an
    # AsyncMock would hand back a coroutine nobody awaits.
    register = getattr(type(redis_handler), "register_background_user", None)
    if register is not None:
        register(redis_handler, stop)


def stop_task_on_its_own_loop(task: threading.Thread | None) -> None:
    return None


def stop_task_from_another_thread(
    task: threading.Thread | None, stop_event: threading.Event
) -> None:
    """Ask a background thread to end without joining it, from any thread."""
    stop_event.set()


def background_task_is_live(task: threading.Thread | None) -> bool:
    return task is not None and task.is_alive()


class LazyStartStopped(BaseException):
    """Raised at a checkpoint of a lazy start whose app has stopped. It is not an
    Exception, so no handler of the start's own failures logs it."""


LAZY_START_STOP: contextvars.ContextVar[threading.Event | None] = (
    contextvars.ContextVar("guard_core_lazy_start_stop", default=None)
)


def lazy_start_checkpoint() -> None:
    """End a lazy start whose app stopped, before it touches Redis or logs."""
    stop = LAZY_START_STOP.get()
    if stop is not None and stop.is_set():
        raise LazyStartStopped


class _LazyStartOwner(Protocol):
    def _lazy_start_runner(self) -> Callable[[], None]: ...


def _run_lazy_start(
    initializer_ref: Callable[[], _LazyStartOwner | None], stop: threading.Event
) -> None:
    LAZY_START_STOP.set(stop)
    try:
        owner = initializer_ref()
        if owner is None:
            return
        run = owner._lazy_start_runner()
        del owner
        lazy_start_checkpoint()
        run()
    except LazyStartStopped:
        return


def start_lazy_init_thread(
    owner: _LazyStartOwner, redis_handler: object
) -> threading.Thread:
    """Start an app's lazy start on a thread that ends when the app stops.
    The stop is one event per start, set when the Redis client closes; the
    thread holds the start only weakly and checks the event before it touches
    Redis or logs. Nothing joins it: a fetch in flight ends by itself."""
    stop = threading.Event()
    stop_before_redis_closes(redis_handler, stop.set)
    thread = threading.Thread(
        target=_run_lazy_start,
        args=(weakref.ref(owner), stop),
        daemon=True,
    )
    thread.start()
    return thread


def run_until_stopped(stop: threading.Event, run: Callable[[], None]) -> None:
    """Run a background refresh on this thread: its checkpoints end it once
    ``stop`` is set, which the Redis client's close does."""
    LAZY_START_STOP.set(stop)
    try:
        run()
    except LazyStartStopped:
        return
