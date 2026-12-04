"""Small append-only SQLite store for acknowledged runtime events."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

MAX_QUERY_LIMIT = 10000
EVENT_ORIGINS = frozenset({"unverified", "trusted_runtime"})


class EventIdConflictError(ValueError):
    """Raised when an event id is reused for different event content."""


class EventStore:
    def __init__(self, path: str | Path):
        self.path = str(path)
        self._lock = threading.RLock()
        self._memory_db = (
            sqlite3.connect(":memory:", timeout=10, check_same_thread=False)
            if self.path == ":memory:" else None
        )
        if self._memory_db is not None:
            self._memory_db.row_factory = sqlite3.Row
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    task_id TEXT,
                    run_id TEXT,
                    session_id TEXT,
                    payload TEXT NOT NULL,
                    origin TEXT NOT NULL DEFAULT 'unverified',
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            columns = {row["name"] for row in db.execute("PRAGMA table_info(events)")}
            if "origin" not in columns:
                # Old telemetry has no authenticated runtime origin. A schema
                # upgrade must not silently turn it into recovery authority.
                db.execute("ALTER TABLE events ADD COLUMN origin TEXT NOT NULL DEFAULT 'unverified'")
            db.execute("CREATE INDEX IF NOT EXISTS events_partition ON events(task_id, run_id, session_id)")
            db.execute("CREATE INDEX IF NOT EXISTS events_origin_kind ON events(origin, kind)")

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = self._memory_db
        if db is None:
            db = sqlite3.connect(self.path, timeout=10)
            db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            if self._memory_db is None:
                db.close()

    def append(self, event: dict[str, Any], *, origin: str = "unverified") -> bool:
        """Commit one event; identical IDs/content return False, conflicts raise."""
        return self.append_many([event], origin=origin)[0]

    def append_many(self, events: list[dict[str, Any]], *, origin: str = "unverified") -> list[bool]:
        """Commit a batch atomically, including duplicate and conflict checks.

        ``origin`` is bound by trusted host code, never read from the event
        body. HTTP telemetry uses the default. This is a local caller boundary,
        not authentication against arbitrary Python code or database writers.
        """
        if origin not in EVENT_ORIGINS:
            raise ValueError("unknown event origin")
        prepared = [(
            event.get("event_id") or str(uuid4()), event["kind"], event["agent_id"],
            event.get("task_id"), event.get("run_id"), event.get("session_id"),
            json.dumps(event.get("payload") or {}, sort_keys=True, ensure_ascii=False), origin,
        ) for event in events]
        inserted = []
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            for incoming in prepared:
                cursor = db.execute(
                    "INSERT INTO events(event_id,kind,agent_id,task_id,run_id,session_id,payload,origin) "
                    "VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING", incoming,
                )
                if cursor.rowcount == 1:
                    inserted.append(True)
                    continue
                existing = db.execute(
                    "SELECT event_id,kind,agent_id,task_id,run_id,session_id,payload,origin "
                    "FROM events WHERE event_id=?", (incoming[0],),
                ).fetchone()
                if existing is None or tuple(existing) != incoming:
                    raise EventIdConflictError("event id already exists with different content")
                inserted.append(False)
        return inserted

    def snapshot_sequence(self) -> int:
        """Return an append-only high watermark shared across recovery reads."""
        with self._lock, self._connect() as db:
            return db.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0]

    def iter_kind(
        self, kind: str, *, origin: str = "unverified", batch_size: int = 1000,
        up_to_sequence: int | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Read one origin/kind in bounded pages up to a fixed high watermark.

        Connections close before yielding a page. The stable watermark excludes
        later writes and lets a broker restore several kinds from one snapshot.
        The database is append-only through this API; direct SQL mutation is
        outside its trusted-host contract.
        """
        if origin not in EVENT_ORIGINS:
            raise ValueError("unknown event origin")
        if not isinstance(batch_size, int) or isinstance(batch_size, bool) or not 1 <= batch_size <= MAX_QUERY_LIMIT:
            raise ValueError("batch_size must be between 1 and 10000")
        if up_to_sequence is None:
            up_to_sequence = self.snapshot_sequence()
        if not isinstance(up_to_sequence, int) or isinstance(up_to_sequence, bool) or up_to_sequence < 0:
            raise ValueError("up_to_sequence must be a nonnegative integer")
        after = 0
        while after < up_to_sequence:
            with self._lock, self._connect() as db:
                rows = db.execute(
                    "SELECT rowid AS sequence, * FROM events "
                    "WHERE origin=? AND kind=? AND rowid>? AND rowid<=? ORDER BY rowid LIMIT ?",
                    (origin, kind, after, up_to_sequence, batch_size),
                ).fetchall()
            if not rows:
                return
            after = rows[-1]["sequence"]
            yield from (self._decode(row) for row in rows)

    def query(
        self, *, task_id: str | None = None, run_id: str | None = None,
        session_id: str | None = None, limit: int = 1000,
    ) -> list[dict[str, Any]]:
        if not 1 <= limit <= MAX_QUERY_LIMIT:
            raise ValueError("limit must be between 1 and 10000")
        clauses, values = [], []
        for column, value in (("task_id", task_id), ("run_id", run_id), ("session_id", session_id)):
            if value is not None:
                clauses.append(f"{column} = ?")
                values.append(value)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock, self._connect() as db:
            rows = db.execute(
                f"SELECT * FROM events{where} ORDER BY rowid LIMIT ?", [*values, limit]
            ).fetchall()
        return [self._decode(row) for row in rows]

    @staticmethod
    def _decode(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "event_id": row["event_id"], "kind": row["kind"], "agent_id": row["agent_id"],
            "task_id": row["task_id"], "run_id": row["run_id"], "session_id": row["session_id"],
            "payload": json.loads(row["payload"]), "created_at": row["created_at"],
        }
