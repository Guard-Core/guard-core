import socket
import threading
import time
from collections.abc import Iterator

import pytest

from guard_core.models import SyncSecurityConfig
from guard_core.sync.handlers import _cloud_provider_fetchers as fetchers
from guard_core.sync.handlers._background_stop import background_task_is_live
from guard_core.sync.handlers.cloud_handler import CloudManager
from guard_core.sync.handlers.redis_handler import RedisManager
from tests.test_sync.conftest import suite_redis_prefix
from tests.test_sync.protocol_only_redis import REDIS_URL

_TOTAL_S = 10.0
_MARGIN_S = 2.0
_BODY_BYTES = 1_000_000


class _TrickleServer:
    """Loopback HTTP server that promises a large body and sends one byte a second,
    so no single read of a fetch ever times out."""

    def __init__(self) -> None:
        self.stopped = threading.Event()
        self.requested = threading.Event()
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self.url = f"http://127.0.0.1:{self._listener.getsockname()[1]}/ranges"
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._listener.settimeout(0.2)
        while not self.stopped.is_set():
            try:
                client, _ = self._listener.accept()
            except OSError:
                continue
            with client:
                client.recv(4096)
                self.requested.set()
                client.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                    + f"Content-Length: {_BODY_BYTES}\r\n\r\n".encode()
                )
                while not self.stopped.is_set():
                    try:
                        client.sendall(b" ")
                    except OSError:
                        break
                    self.stopped.wait(1.0)

    def stop(self) -> None:
        self.stopped.set()
        self._thread.join(_TOTAL_S)
        assert not self._thread.is_alive(), self._thread.name
        self._listener.close()


@pytest.fixture
def trickle(monkeypatch: pytest.MonkeyPatch) -> Iterator[_TrickleServer]:
    server = _TrickleServer()
    monkeypatch.setattr(fetchers, "AWS_RANGES_URL", server.url)
    yield server
    server.stop()


def test_a_provider_sending_one_byte_a_second_ends_the_fetch_in_total_time(
    trickle: _TrickleServer,
) -> None:
    outcome: list[object] = []
    fetch = threading.Thread(
        target=lambda: outcome.append(fetchers.fetch_aws_ip_ranges()), daemon=True
    )
    started = time.monotonic()
    fetch.start()

    fetch.join(_TOTAL_S + _MARGIN_S)

    assert not fetch.is_alive(), "the fetch is still reading past the total deadline"
    assert time.monotonic() - started <= _TOTAL_S + _MARGIN_S
    assert outcome == [(set(), {})]


def test_a_trickling_provider_does_not_keep_the_refresh_thread_after_the_close(
    trickle: _TrickleServer,
) -> None:
    redis = RedisManager(
        SyncSecurityConfig(
            enable_redis=True,
            redis_url=REDIS_URL,
            redis_prefix=suite_redis_prefix("wp-f7-trickle"),
            enable_agent=False,
            block_cloud_providers={"AWS"},
        )
    )
    redis.initialize()
    cloud = CloudManager._fresh()
    cloud.redis_handler = redis
    started = time.monotonic()
    cloud.schedule_refresh({"AWS"})
    task = cloud._refresh_task
    assert trickle.requested.wait(_TOTAL_S)

    redis.close()
    while background_task_is_live(task) and time.monotonic() - started < 30:
        time.sleep(0.05)

    assert not background_task_is_live(task)
    assert time.monotonic() - started <= _TOTAL_S + _MARGIN_S
