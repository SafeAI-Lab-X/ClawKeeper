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
            db.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    event_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    task_id TEXT,
                    run_id TEXT,
                    session_id TEXT,
                    payload TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
            """)
            db.execute("CREATE INDEX IF NOT EXISTS events_partition ON events(task_id, run_id, session_id)")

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

    def append(self, event: dict[str, Any]) -> bool:
        """Commit one event; identical IDs/content return False, conflicts raise."""
        incoming = (
            event.get("event_id") or str(uuid4()), event["kind"], event["agent_id"],
            event.get("task_id"), event.get("run_id"), event.get("session_id"),
            json.dumps(event.get("payload") or {}, sort_keys=True, ensure_ascii=False),
        )
        with self._lock, self._connect() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "INSERT INTO events(event_id,kind,agent_id,task_id,run_id,session_id,payload) "
                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(event_id) DO NOTHING", incoming,
            )
            if cursor.rowcount == 1:
                return True
            existing = db.execute(
                "SELECT event_id,kind,agent_id,task_id,run_id,session_id,payload "
                "FROM events WHERE event_id=?", (incoming[0],),
            ).fetchone()
            if existing is None or tuple(existing) != incoming:
                raise EventIdConflictError("event id already exists with different content")
            return False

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
