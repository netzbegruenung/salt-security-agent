from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

import pytest
from click.testing import CliRunner

import agent.scheduler as scheduler
from agent.history import KIND_CHAT, KIND_SCAN, STATUS_FAILED, Recorder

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

    def get(self, key):
        return self.data[key][0] if key in self.data else None

    def ttl(self, key):
        return self.data[key][1] if key in self.data else -2

    def scan_iter(self, match):
        return [key for key in list(self.data) if fnmatch(key, match)]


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

    def apply_async(args, expires=None):
        if fail:
            raise ConnectionError("broker down")
        queued.append((args[0], expires))
        return Result(f"task-{len(queued)}")

    monkeypatch.setattr(tasks.scan_minion, "apply_async", apply_async)
    return queued


def test_second_scan_of_a_minion_is_refused(monkeypatch, tasks, redis) -> None:
    queued = _patch_queue(monkeypatch, tasks)
    assert tasks.enqueue_scan("web-01") == "task-1"
    with pytest.raises(tasks.ScanRefused, match="already queued or running.*expires in 7d00h"):
        tasks.enqueue_scan("web-01")
    assert tasks.enqueue_scan("web-01", force=True) == "task-2"
    assert [m for m, _ in queued] == ["web-01", "web-01"]

    enqueued, refused = tasks.enqueue_scans(["web-01", "db-01"])
    assert enqueued == [("db-01", "task-3")]
    assert [m for m, _ in refused] == ["web-01"]


def test_manual_scans_do_not_expire_in_the_queue(monkeypatch, tasks, redis) -> None:
    queued = _patch_queue(monkeypatch, tasks)
    tasks.enqueue_scan("web-01")
    assert queued == [("web-01", None)]
    assert redis.data["salt:in_progress:web-01"] == ("queued", scheduler.QUEUED_TTL)

    # A worker starting the scan shortens the lock to the running TTL.
    scheduler.refresh_in_progress("redis://", "web-01")
    assert redis.data["salt:in_progress:web-01"] == ("running", scheduler.IN_PROGRESS_TTL)


def test_flush_releases_only_queued_locks(monkeypatch, tasks, redis) -> None:
    _patch_queue(monkeypatch, tasks)
    tasks.enqueue_scans(["web-01", "db-01"])
    scheduler.refresh_in_progress("redis://", "db-01")
    redis.set("unrelated", "queued")

    assert scheduler.release_queued_locks("redis://") == 1
    assert set(redis.data) == {"salt:in_progress:db-01", "unrelated"}


def test_lock_is_released_when_queuing_fails(monkeypatch, tasks, redis) -> None:
    _patch_queue(monkeypatch, tasks, fail=True)
    with pytest.raises(ConnectionError):
        tasks.enqueue_scan("web-01")
    assert redis.data == {}


def test_scanned_minions_counts_scans_of_any_status(store) -> None:
    Recorder.start(store, KIND_SCAN, "web-01")
    Recorder.start(store, KIND_SCAN, "db-01").finish(STATUS_FAILED)
    Recorder.start(store, KIND_CHAT, "mail-01")
    assert store.scanned_minions() == {"web-01", "db-01"}


def test_scan_missing_queues_minions_without_a_scan(monkeypatch, tasks, store) -> None:
    from agent import cli

    Recorder.start(store, KIND_SCAN, "web-01")
    Recorder.start(store, KIND_CHAT, "mail-01")
    monkeypatch.setattr(scheduler, "_list_accepted_minions", lambda: ["web-01", "db-01", "mail-01"])
    monkeypatch.setattr(cli, "_open_history_store", lambda cfg, required: store)
    requested: list = []

    def enqueue_scans(minions, force=False):
        requested.extend(minions)
        return [(m, f"task-{m}") for m in minions], []

    monkeypatch.setattr(tasks, "enqueue_scans", enqueue_scans)
    result = CliRunner().invoke(cli.cli, ["scan", "--missing", "--config", str(REPO_CONFIG)])
    assert result.exit_code == 0, result.output
    assert requested == ["db-01", "mail-01"]
    assert "Enqueued 2 scan task(s)." in result.output


def test_scan_missing_conflicts_with_all() -> None:
    from agent import cli

    result = CliRunner().invoke(cli.cli, ["scan", "--missing", "--all", "--config", str(REPO_CONFIG)])
    assert result.exit_code != 0
    assert "only one of" in result.output
