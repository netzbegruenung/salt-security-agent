from __future__ import annotations

import multiprocessing
import os
import stat
import time
from datetime import datetime, timedelta
from pathlib import Path

from agent.history import (
    KIND_CHAT,
    KIND_SCAN,
    HistoryStore,
    NullRecorder,
    Recorder,
    open_store,
    parse_query,
    unwrap_untrusted,
)
from agent.llm_client import wrap_untrusted


def test_database_is_owner_only(store: HistoryStore) -> None:
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600


def test_load_context_starts_from_last_compaction(store: HistoryStore) -> None:
    recorder = Recorder.start(store, KIND_CHAT, "web-01")
    recorder.message({"role": "system", "content": "sys"})
    recorder.message({"role": "user", "content": "one"})
    recorder.message({"role": "assistant", "content": "two"})
    compacted = [{"role": "system", "content": "sys"}, {"role": "user", "content": "summary"}]
    recorder.compaction(compacted)
    recorder.notice("not part of the context")
    recorder.message({"role": "user", "content": "three"})

    assert store.load_context(recorder.conversation_id) == compacted + [
        {"role": "user", "content": "three"}
    ]
    # The log itself keeps everything.
    types = [event.type for event in store.events(recorder.conversation_id)]
    assert types == ["message", "message", "message", "compaction", "notice", "message"]


def test_child_conversation_is_linked(store: HistoryStore) -> None:
    parent = Recorder.start(store, KIND_SCAN, "web-01")
    child = parent.child("subagent", "web-01", title="#1: crons")
    assert store.get_conversation(child.conversation_id).parent_id == parent.conversation_id
    link = store.events(parent.conversation_id)[-1]
    assert link.type == "subagent"
    assert link.data["conversation_id"] == child.conversation_id


def test_recorder_survives_a_broken_database(store: HistoryStore) -> None:
    recorder = Recorder.start(store, KIND_SCAN, "web-01")
    store.close()
    recorder.message({"role": "user", "content": "x"})  # must not raise
    recorder.finish("done")


def test_start_without_store_is_null() -> None:
    assert isinstance(Recorder.start(None, KIND_SCAN, "web-01"), NullRecorder)


def test_search_filters(store: HistoryStore) -> None:
    a = store.create_conversation(KIND_SCAN, "web-01.example.com")
    b = store.create_conversation(KIND_CHAT, "db-01.example.com")
    c = store.create_conversation(KIND_CHAT, "web_02")
    old = time.time() - 10 * 86_400
    store._conn.execute("UPDATE conversations SET started_at = ? WHERE id = ?", (old, a))

    ids = lambda text: [row.id for row in store.search(parse_query(text))]  # noqa: E731
    assert set(ids("")) == {a, b, c}
    assert ids("web") == [c, a]
    assert ids("web 7d") == [c]
    assert ids("kind:chat example") == [b]
    # LIKE wildcards in the search text are literal.
    assert ids("web_") == [c]
    assert ids("%") == []


def test_parse_query_dates() -> None:
    now = datetime(2026, 12, 2, 15, 0).timestamp()
    query = parse_query("2026-11-30", now=now)
    assert query.since == datetime(2026, 11, 30).timestamp()
    assert query.until == datetime(2026, 12, 1).timestamp()

    query = parse_query("2026-11-01..2026-11-15", now=now)
    assert query.since == datetime(2026, 11, 1).timestamp()
    assert query.until == datetime(2026, 11, 16).timestamp()

    query = parse_query("..2026-11-15", now=now)
    assert query.since is None

    query = parse_query("24h web", now=now)
    assert query.since == now - 86_400
    assert query.minion_terms == ["web"]

    assert parse_query("today", now=now).since == datetime(2026, 12, 2).timestamp()
    yesterday = parse_query("yesterday", now=now)
    assert yesterday.since == (datetime(2026, 12, 2) - timedelta(days=1)).timestamp()

    assert parse_query("2026-13-45", now=now).errors
    assert parse_query("kind:nope", now=now).errors


def test_prune_keeps_recent_and_open(store: HistoryStore) -> None:
    old_done = store.create_conversation(KIND_SCAN, "a", status="done")
    old_open = store.create_conversation(KIND_CHAT, "b", status="open")
    recent = store.create_conversation(KIND_SCAN, "c", status="done")
    child = store.create_conversation("subagent", "a", parent_id=old_done, status="done")
    old = time.time() - 40 * 86_400
    store._conn.execute(
        "UPDATE conversations SET started_at = ? WHERE id IN (?, ?)", (old, old_done, old_open)
    )
    store.append_event(old_done, "notice", {"text": "x"})

    store.prune(30)
    remaining = {row.id for row in store.search(parse_query(""))}
    assert remaining == {old_open, recent}
    assert store.get_conversation(child) is None
    assert store.events(old_done) == []


def test_delete_conversation_takes_sub_agents_and_events(store: HistoryStore) -> None:
    scan = Recorder.start(store, KIND_SCAN, "web-01")
    child = scan.child("subagent", "web-01", title="#1: crons")
    grandchild = child.child("subagent", "web-01", title="#1.1")
    other = store.create_conversation(KIND_CHAT, "db-01")
    child.message({"role": "user", "content": "x"})

    assert store.delete_conversation(scan.conversation_id)
    assert not store.delete_conversation(scan.conversation_id)
    for gone in (scan, child, grandchild):
        assert store.get_conversation(gone.conversation_id) is None
        assert store.events(gone.conversation_id) == []
    assert store.get_conversation(other) is not None

    # A worker still writing to it fails quietly.
    scan.message({"role": "user", "content": "late"})
    scan.finish("done")
    assert store.get_conversation(scan.conversation_id) is None


def test_unwrap_untrusted() -> None:
    assert unwrap_untrusted(wrap_untrusted("a\nb", "abc123")) == ("a\nb", True)
    assert unwrap_untrusted("plain") == ("plain", False)


def _write_many(path: str, worker: int) -> None:
    store = HistoryStore(path)
    for index in range(50):
        recorder = Recorder.start(store, KIND_SCAN, f"m{worker}")
        recorder.message({"role": "user", "content": f"{worker}-{index}"})
        recorder.finish("done")
    store.close()


def test_parallel_processes(tmp_path: Path) -> None:
    path = str(tmp_path / "shared.db")
    HistoryStore(path).close()
    context = multiprocessing.get_context("spawn")
    processes = [context.Process(target=_write_many, args=(path, i)) for i in range(4)]
    for process in processes:
        process.start()
    for process in processes:
        process.join(60)
        assert process.exitcode == 0
    store = HistoryStore(path)
    rows = store.search(parse_query(""), limit=1000)
    assert len(rows) == 200
    assert all(row.status == "done" for row in rows)


def test_open_store_is_per_process_and_prunes(history_cfg) -> None:
    history_cfg.retention_days = 1
    first = open_store(history_cfg)
    assert first is not None
    assert open_store(history_cfg) is first


def test_open_store_failure_returns_none(tmp_path: Path, history_cfg) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("")
    history_cfg.database_path = blocker / "history.db"
    assert open_store(history_cfg) is None
