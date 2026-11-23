import pytest

from guard_core.sync.handlers import cloud_handler as cloud_module
from guard_core.sync.handlers.cloud_handler import CloudManager


def test_a_failed_range_fetch_is_not_retried_before_its_delay_and_is_after_it(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = [1000.0]
    monkeypatch.setattr(cloud_module.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(cloud_module, "retry_delay_seconds", lambda failures: 60.0)
    manager = CloudManager._fresh()

    manager._note_range_attempt(["AWS"])

    assert manager._range_retry_at == 1060.0
    clock[0] = 1059.9
    assert manager.ranges_retry_due(["AWS"]) is False
    clock[0] = 1060.0
    assert manager.ranges_retry_due(["AWS"]) is True
