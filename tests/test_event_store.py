from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from clawkeeper_core import event_store
from clawkeeper_core.event_store import EventStore


def test_event_store_deduplicates_and_reads_after_reopen(tmp_path):
    path = tmp_path / "events.sqlite3"
    event = {
        "event_id": "event-1", "kind": "tool_completed", "agent_id": "analyst",
        "task_id": "task-1", "run_id": "run-1", "session_id": "session-1",
        "payload": {"result_ref": "artifact-1", "ok": True},
    }

    assert EventStore(path).append(event) is True
    # JSON key order is irrelevant when retrying the same event.
    assert EventStore(path).append({**event, "payload": dict(reversed(list(event["payload"].items())))}) is False
    reopened = EventStore(path)
    assert reopened.query(task_id="task-1", run_id="run-1", session_id="session-1") == [
        {
            **event,
            "created_at": reopened.query(task_id="task-1")[0]["created_at"],
        }
    ]
    assert reopened.query(task_id="other-task") == []


def test_memory_event_store_retains_rows_across_calls():
    store = EventStore(":memory:")
    event = {
        "event_id": "memory-event", "kind": "tool_completed", "agent_id": "analyst",
        "task_id": "task-1", "payload": {"result_ref": "artifact-1"},
    }

    assert store.append(event) is True
    assert store.append(event) is False
    assert store.query(task_id="task-1")[0]["event_id"] == "memory-event"


def test_events_without_ids_are_distinct_occurrences():
    store = EventStore(":memory:")
    event = {"kind": "tool_started", "agent_id": "analyst", "task_id": "task-1"}

    assert store.append(event) is True
    assert store.append(event) is True
    rows = store.query(task_id="task-1")
    expected_occurrences = 2
    assert len(rows) == expected_occurrences
    assert rows[0]["event_id"] != rows[1]["event_id"]


def test_event_store_rejects_event_id_reuse_with_different_content(tmp_path):
    store = EventStore(tmp_path / "events.sqlite3")
    event = {"event_id": "event-conflict", "kind": "tool_started", "agent_id": "analyst",
             "task_id": "task-1", "payload": {"tool": "aggregate_sales"}}
    store.append(event)

    with pytest.raises(ValueError, match="event id already exists"):
        store.append({**event, "payload": {"tool": "send_summary"}})
    assert store.query(task_id="task-1")[0]["payload"] == {"tool": "aggregate_sales"}


def test_event_query_rejects_invalid_limits(tmp_path):
    with pytest.raises(ValueError, match="limit must be between"):
        EventStore(tmp_path / "events.sqlite3").query(limit=0)


def test_separate_writers_deduplicate_concurrent_retries(tmp_path):
    path = tmp_path / "events.sqlite3"
    stores = [EventStore(path) for _ in range(4)]
    event = {"event_id": "concurrent", "kind": "completed", "agent_id": "agent"}
    with ThreadPoolExecutor(max_workers=len(stores)) as executor:
        inserted = list(executor.map(lambda store: store.append(event), stores))
    assert sum(inserted) == 1
    assert len(EventStore(path).query()) == 1


def test_file_connections_close_after_success_and_rollback(tmp_path, monkeypatch):
    connections = []
    connect = sqlite3.connect

    def tracked_connect(*args, **kwargs):
        db = connect(*args, **kwargs)
        connections.append(db)
        return db

    monkeypatch.setattr(event_store.sqlite3, "connect", tracked_connect)
    store = EventStore(tmp_path / "events.sqlite3")
    event = {"event_id": "closed", "kind": "completed", "agent_id": "agent"}
    store.append(event)
    store.query()
    with pytest.raises(ValueError):
        store.append({**event, "kind": "failed"})
    for db in connections:
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            db.execute("SELECT 1")
