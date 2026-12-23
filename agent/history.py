"""Persistent record of every conversation with the model.

Scans, their sub-agents, and interactive chats all write here, so an operator can
review afterwards exactly what the agent saw, did, and concluded — including runs no
one was watching.

The log is append-only. Each conversation is a row in `conversations`; everything
that happened in it is a row in `events`:

- `message`    one chat-completions message exactly as it was sent to or received from
               the model (tool results still carry their untrusted-data markers)
- `compaction` the full message list that replaced the history after compaction
- `approval`   the operator's decision on one gated tool call, with what was shown
- `notice`     a status line shown to the operator
- `subagent`   a pointer to a child conversation

Compaction rewrites the in-memory history, so the log — not a snapshot — is the
source of truth: the transcript stays complete, and the model's context can be
rebuilt from the last `compaction` event plus the messages after it.

Recording is best effort. A failing database is logged and otherwise ignored; it
must never take a scan down with it.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent.config import HistoryConfig

logger = logging.getLogger(__name__)

KIND_SCAN = "scan"
KIND_SUBAGENT = "subagent"
KIND_CHAT = "chat"

STATUS_RUNNING = "running"
STATUS_OPEN = "open"
STATUS_CLOSED = "closed"
STATUS_DONE = "done"
STATUS_FAILED = "failed"
STATUS_NO_REPORT = "no_report"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS conversations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    kind        TEXT NOT NULL,
    minion      TEXT NOT NULL,
    parent_id   INTEGER REFERENCES conversations(id) ON DELETE CASCADE,
    task_id     TEXT,
    model       TEXT,
    nonce       TEXT,
    title       TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    risk        TEXT,
    result      TEXT,
    error       TEXT,
    started_at  REAL NOT NULL,
    updated_at  REAL NOT NULL,
    ended_at    REAL
);
CREATE INDEX IF NOT EXISTS conversations_started ON conversations(started_at);
CREATE INDEX IF NOT EXISTS conversations_minion ON conversations(minion);
CREATE INDEX IF NOT EXISTS conversations_parent ON conversations(parent_id);

CREATE TABLE IF NOT EXISTS events (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id INTEGER NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
    created_at      REAL NOT NULL,
    type            TEXT NOT NULL,
    data            TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_conversation ON events(conversation_id, id);
"""

_CONVERSATION_FIELDS = {
    "title",
    "status",
    "risk",
    "result",
    "error",
    "ended_at",
    "task_id",
    "model",
    "nonce",
}


@dataclass
class Conversation:
    id: int
    kind: str
    minion: str
    parent_id: int | None
    task_id: str | None
    model: str | None
    nonce: str | None
    title: str
    status: str
    risk: str | None
    result: str | None
    error: str | None
    started_at: float
    updated_at: float
    ended_at: float | None

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Conversation":
        return cls(**{key: row[key] for key in row.keys()})


@dataclass
class Event:
    id: int
    conversation_id: int
    created_at: float
    type: str
    data: dict[str, Any]


class HistoryStore:
    """A SQLite database shared by workers, Beat and chats.

    One connection per process (and per store object); calls are serialised with a
    lock so a chat's worker thread and its UI thread can share it. WAL mode plus a
    busy timeout lets several worker processes write at the same time.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        if str(self.path) != ":memory:":
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if not self.path.exists():
                # Owner-only from the first byte: the log holds minion file contents.
                # SQLite gives its -wal and -shm files the same mode.
                os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.path), timeout=30, isolation_level=None, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 30000")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA foreign_keys = ON")
        with self._lock:
            self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- writing ---------------------------------------------------------------

    def create_conversation(
        self,
        kind: str,
        minion: str,
        *,
        parent_id: int | None = None,
        task_id: str | None = None,
        model: str | None = None,
        nonce: str | None = None,
        title: str = "",
        status: str = STATUS_RUNNING,
    ) -> int:
        now = time.time()
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO conversations (kind, minion, parent_id, task_id, model, nonce, "
                "title, status, started_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (kind, minion, parent_id, task_id, model, nonce, title, status, now, now),
            )
            return int(cursor.lastrowid)

    def update_conversation(self, conversation_id: int, **fields: Any) -> None:
        unknown = set(fields) - _CONVERSATION_FIELDS
        if unknown:
            raise ValueError(f"unknown conversation fields: {sorted(unknown)}")
        fields["updated_at"] = time.time()
        assignments = ", ".join(f"{key} = ?" for key in fields)
        with self._lock:
            self._conn.execute(
                f"UPDATE conversations SET {assignments} WHERE id = ?",
                (*fields.values(), conversation_id),
            )

    def append_event(self, conversation_id: int, type_: str, data: dict[str, Any]) -> int:
        now = time.time()
        payload = json.dumps(data, ensure_ascii=False, default=repr)
        with self._lock:
            cursor = self._conn.execute(
                "INSERT INTO events (conversation_id, created_at, type, data) VALUES (?, ?, ?, ?)",
                (conversation_id, now, type_, payload),
            )
            self._conn.execute(
                "UPDATE conversations SET updated_at = ? WHERE id = ?", (now, conversation_id)
            )
            return int(cursor.lastrowid)

    def prune(self, retention_days: float) -> int:
        """Delete conversations started more than `retention_days` ago."""
        cutoff = time.time() - retention_days * 86_400
        with self._lock:
            cursor = self._conn.execute(
                "DELETE FROM conversations WHERE started_at < ? AND status NOT IN (?, ?)",
                (cutoff, STATUS_RUNNING, STATUS_OPEN),
            )
            return cursor.rowcount

    def claim_running(self, conversation_id: int, expected_task_id: str | None, task_id: str) -> bool:
        """Hand a running conversation to `task_id`, unless another task took it first."""
        with self._lock:
            cursor = self._conn.execute(
                "UPDATE conversations SET task_id = ?, updated_at = ? "
                "WHERE id = ? AND status = ? AND task_id IS ?",
                (task_id, time.time(), conversation_id, STATUS_RUNNING, expected_task_id),
            )
            return cursor.rowcount > 0

    def delete_conversation(self, conversation_id: int) -> bool:
        """Delete one conversation, its events and its sub-agents. False if it was gone."""
        with self._lock:
            cursor = self._conn.execute("DELETE FROM conversations WHERE id = ?", (conversation_id,))
            return cursor.rowcount > 0

    # -- reading ---------------------------------------------------------------

    def get_conversation(self, conversation_id: int) -> Conversation | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
            ).fetchone()
        return Conversation.from_row(row) if row else None

    def children(self, conversation_id: int) -> list[Conversation]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM conversations WHERE parent_id = ? ORDER BY id", (conversation_id,)
            ).fetchall()
        return [Conversation.from_row(row) for row in rows]

    def search(self, query: "Query", limit: int = 500) -> list[Conversation]:
        clauses: list[str] = []
        params: list[Any] = []
        if query.kinds:
            clauses.append(f"kind IN ({', '.join('?' for _ in query.kinds)})")
            params.extend(query.kinds)
        for term in query.minion_terms:
            clauses.append("minion LIKE ? ESCAPE '\\'")
            escaped = term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            params.append(f"%{escaped}%")
        if query.since is not None:
            clauses.append("started_at >= ?")
            params.append(query.since)
        if query.until is not None:
            clauses.append("started_at < ?")
            params.append(query.until)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            rows = self._conn.execute(
                f"SELECT * FROM conversations {where} ORDER BY started_at DESC, id DESC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [Conversation.from_row(row) for row in rows]

    def scanned_minions(self) -> set[str]:
        """Minions with at least one recorded scan, whatever its status."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT minion FROM conversations WHERE kind = ?", (KIND_SCAN,)
            ).fetchall()
        return {row["minion"] for row in rows}

    def events(self, conversation_id: int, *, after: int = 0) -> list[Event]:
        """Events of a conversation in order; `after` skips those up to that event id."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE conversation_id = ? AND id > ? ORDER BY id",
                (conversation_id, after),
            ).fetchall()
        return [
            Event(
                id=row["id"],
                conversation_id=row["conversation_id"],
                created_at=row["created_at"],
                type=row["type"],
                data=json.loads(row["data"]),
            )
            for row in rows
        ]

    def load_context(self, conversation_id: int) -> list[dict[str, Any]]:
        """The message list the model last worked with, rebuilt from the log."""
        messages: list[dict[str, Any]] = []
        for event in self.events(conversation_id):
            if event.type == "compaction":
                messages = list(event.data.get("messages") or [])
            elif event.type == "message":
                messages.append(event.data["message"])
        return messages


# -- recording -----------------------------------------------------------------


class Recorder:
    """Writes one conversation. Every method swallows database errors."""

    def __init__(self, store: HistoryStore, conversation_id: int) -> None:
        self.store = store
        self.conversation_id = conversation_id

    @classmethod
    def start(
        cls,
        store: HistoryStore | None,
        kind: str,
        minion: str,
        **fields: Any,
    ) -> "Recorder | NullRecorder":
        if store is None:
            return NullRecorder()
        try:
            return cls(store, store.create_conversation(kind, minion, **fields))
        except Exception as exc:
            logger.warning("Could not start a %s record for %s: %s", kind, minion, exc)
            return NullRecorder()

    @classmethod
    def attach(cls, store: HistoryStore, conversation_id: int) -> "Recorder":
        """Continue writing an existing conversation."""
        return cls(store, conversation_id)

    def _safely(self, what: str, fn, *args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            logger.warning(
                "History: could not %s for conversation %s: %s", what, self.conversation_id, exc
            )
            return None

    def event(self, type_: str, data: dict[str, Any]) -> None:
        self._safely("record an event", self.store.append_event, self.conversation_id, type_, data)

    def message(self, message: dict[str, Any], **meta: Any) -> None:
        data: dict[str, Any] = {"message": message}
        if meta:
            data["meta"] = meta
        self.event("message", data)

    def compaction(self, messages: list[dict[str, Any]]) -> None:
        self.event("compaction", {"messages": messages})

    def notice(self, text: str) -> None:
        self.event("notice", {"text": text})

    def approval(self, name: str, shown: dict[str, Any], approved: bool) -> None:
        self.event("approval", {"tool": name, "shown": shown, "approved": approved})

    def update(self, **fields: Any) -> None:
        self._safely("update", self.store.update_conversation, self.conversation_id, **fields)

    def finish(self, status: str, **fields: Any) -> None:
        self.update(status=status, ended_at=time.time(), **fields)

    def child(self, kind: str, minion: str, **fields: Any) -> "Recorder | NullRecorder":
        child = Recorder.start(self.store, kind, minion, parent_id=self.conversation_id, **fields)
        if child.conversation_id is not None:
            self.event(kind, {"conversation_id": child.conversation_id, **fields})
        return child


class NullRecorder:
    """Stands in when recording is disabled or the database is unavailable."""

    conversation_id: int | None = None
    store: HistoryStore | None = None

    def event(self, type_: str, data: dict[str, Any]) -> None:
        pass

    def message(self, message: dict[str, Any], **meta: Any) -> None:
        pass

    def compaction(self, messages: list[dict[str, Any]]) -> None:
        pass

    def notice(self, text: str) -> None:
        pass

    def approval(self, name: str, shown: dict[str, Any], approved: bool) -> None:
        pass

    def update(self, **fields: Any) -> None:
        pass

    def finish(self, status: str, **fields: Any) -> None:
        pass

    def child(self, kind: str, minion: str, **fields: Any) -> "NullRecorder":
        return NullRecorder()


AnyRecorder = Recorder | NullRecorder


_stores: dict[tuple[int, str], HistoryStore] = {}
_stores_lock = threading.Lock()


def open_store(cfg: "HistoryConfig | None", *, prune: bool = True) -> HistoryStore | None:
    """The process-wide store for `cfg`, or None if recording is off or unavailable.

    Cached per process ID: a Celery prefork child must not reuse its parent's
    connection.
    """
    if cfg is None or not cfg.enabled:
        return None
    key = (os.getpid(), str(cfg.database_path))
    with _stores_lock:
        store = _stores.get(key)
        if store is not None:
            return store
        try:
            store = HistoryStore(cfg.database_path)
        except Exception as exc:
            logger.warning("Conversation history disabled: cannot open %s: %s", cfg.database_path, exc)
            return None
        if prune and cfg.retention_days is not None:
            try:
                removed = store.prune(cfg.retention_days)
                if removed:
                    logger.info("Pruned %d conversation(s) older than %s day(s).", removed, cfg.retention_days)
            except Exception as exc:
                logger.warning("Could not prune conversation history: %s", exc)
        _stores[key] = store
        return store


def title_from(text: str, limit: int = 80) -> str:
    line = " ".join(text.strip().split())
    return line if len(line) <= limit else line[: limit - 1] + "…"


_UNTRUSTED_RE = re.compile(
    r"\A⟦UNTRUSTED-DATA:(?P<nonce>[0-9a-f]+)⟧\n(?P<body>.*)\n⟦END-UNTRUSTED-DATA:(?P=nonce)⟧\Z",
    re.DOTALL,
)


def unwrap_untrusted(content: str) -> tuple[str, bool]:
    """Strip the markers `wrap_untrusted` added, for display. Returns (text, was_wrapped)."""
    match = _UNTRUSTED_RE.match(content)
    if match is None:
        return content, False
    return match.group("body"), True


# -- search queries --------------------------------------------------------------


@dataclass
class Query:
    minion_terms: list[str] = field(default_factory=list)
    since: float | None = None
    until: float | None = None
    kinds: tuple[str, ...] = ()
    errors: list[str] = field(default_factory=list)


_DURATION_RE = re.compile(r"^(\d+)([mhdw])$")
_DURATION_UNITS = {"m": 60, "h": 3_600, "d": 86_400, "w": 604_800}
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _day_start(day: datetime) -> float:
    return day.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def _parse_date(text: str) -> datetime:
    return datetime.strptime(text, "%Y-%m-%d")


def parse_query(text: str, now: float | None = None) -> Query:
    """Turn the search box text into filters.

    Tokens, combined with AND:
      today, yesterday          that local day
      30m, 24h, 7d, 2w          started within the last ...
      2026-11-30                that local day
      2026-11-01..2026-11-15    inclusive range; either side may be left open
      kind:chat|scan|subagent   restrict the kind
      anything else             substring of the minion ID
    """
    now = time.time() if now is None else now
    query = Query()

    def narrow(since: float | None, until: float | None) -> None:
        if since is not None:
            query.since = since if query.since is None else max(query.since, since)
        if until is not None:
            query.until = until if query.until is None else min(query.until, until)

    today = datetime.fromtimestamp(now)
    for token in text.split():
        lowered = token.lower()
        if lowered == "today":
            narrow(_day_start(today), None)
        elif lowered == "yesterday":
            start = _day_start(today - timedelta(days=1))
            narrow(start, _day_start(today))
        elif match := _DURATION_RE.match(lowered):
            narrow(now - int(match.group(1)) * _DURATION_UNITS[match.group(2)], None)
        elif _DATE_RE.match(token):
            try:
                day = _parse_date(token)
            except ValueError:
                query.errors.append(f"bad date: {token}")
                continue
            narrow(_day_start(day), _day_start(day + timedelta(days=1)))
        elif ".." in token:
            left, _, right = token.partition("..")
            try:
                since = _day_start(_parse_date(left)) if left else None
                until = _day_start(_parse_date(right) + timedelta(days=1)) if right else None
            except ValueError:
                query.errors.append(f"bad date range: {token}")
                continue
            narrow(since, until)
        elif lowered.startswith("kind:"):
            kind = lowered[5:]
            if kind not in (KIND_CHAT, KIND_SCAN, KIND_SUBAGENT):
                query.errors.append(f"unknown kind: {kind}")
                continue
            query.kinds = (kind,)
        else:
            query.minion_terms.append(token)
    return query
