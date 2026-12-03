from __future__ import annotations

from pathlib import Path

import pytest

import agent.scheduler as scheduler

REPO_CONFIG = Path(__file__).resolve().parent.parent / "config.toml"


class FakeRedis:
    def __init__(self) -> None:
        self.data: dict[str, tuple[str, int]] = {}

    def set(self, key, value, nx=False, ex=None):
        if nx and key in self.data:
            return None
        self.data[key] = (value, ex)
        return True

    def delete(self, key):
        self.data.pop(key, None)

    def ttl(self, key):
        return self.data[key][1] if key in self.data else -2


@pytest.fixture
def tasks(monkeypatch):
    monkeypatch.setenv("SALT_SECURITY_AGENT_CONFIG", str(REPO_CONFIG))
    import agent.tasks as tasks

    return tasks


@pytest.fixture
def redis(monkeypatch) -> FakeRedis:
    fake = FakeRedis()
    monkeypatch.setattr(scheduler, "_redis_client", lambda url: fake)
    return fake


class Result:
    def __init__(self, id_: str) -> None:
        self.id = id_


def _patch_queue(monkeypatch, tasks, fail: bool = False) -> list:
    queued: list = []

    def apply_async(args, expires):
        if fail:
            raise ConnectionError("broker down")
        queued.append(args[0])
        return Result(f"task-{len(queued)}")

    monkeypatch.setattr(tasks.scan_minion, "apply_async", apply_async)
    return queued


def test_second_scan_of_a_minion_is_refused(monkeypatch, tasks, redis) -> None:
    queued = _patch_queue(monkeypatch, tasks)
    assert tasks.enqueue_scan("web-01") == "task-1"
    with pytest.raises(tasks.ScanRefused, match="already queued or running.*expires in 4h00m"):
        tasks.enqueue_scan("web-01")
    assert tasks.enqueue_scan("web-01", force=True) == "task-2"
    assert queued == ["web-01", "web-01"]

    enqueued, refused = tasks.enqueue_scans(["web-01", "db-01"])
    assert enqueued == [("db-01", "task-3")]
    assert [m for m, _ in refused] == ["web-01"]


def test_lock_is_released_when_queuing_fails(monkeypatch, tasks, redis) -> None:
    _patch_queue(monkeypatch, tasks, fail=True)
    with pytest.raises(ConnectionError):
        tasks.enqueue_scan("web-01")
    assert redis.data == {}
