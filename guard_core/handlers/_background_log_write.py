import contextlib
import logging
import sys
import traceback
from collections.abc import Iterator


@contextlib.contextmanager
def reporting_a_failed_log_write() -> Iterator[None]:
    """Wrap a log write of background work (a task or thread nobody waits for): a
    write that raises is reported as ``logging.Handler.handleError`` reports a failed
    emit, to stderr, only when ``logging.raiseExceptions`` is set and there is a
    stderr. Unlike ``handleError`` it also swallows every failure of the report itself
    (a stderr whose write raises, a closed stderr), so nothing reaches
    ``threading.excepthook``, the loop's exception handler or a "Task exception was
    never retrieved" warning. It catches ``Exception`` only: ``KeyboardInterrupt``,
    ``SystemExit`` and ``asyncio.CancelledError`` propagate. The failed line is
    dropped, never retried."""
    try:
        yield
    except Exception as error:
        if logging.raiseExceptions and sys.stderr:
            with contextlib.suppress(Exception):
                traceback.print_exception(error, file=sys.stderr)
