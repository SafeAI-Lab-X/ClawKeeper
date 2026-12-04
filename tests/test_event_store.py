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


@pytest.mark.parametrize("memory", [False, True])
def test_batch_conflict_rolls_back_all_rows_and_duplicate_status_is_per_event(tmp_path, memory):
    store = EventStore(":memory:" if memory else tmp_path / "events.sqlite3")
    original = {"event_id": "existing", "kind": "started", "agent_id": "analyst"}
    pending = {"event_id": "pending", "kind": "message_delivered", "agent_id": "retriever"}
    assert store.append(original)
    with pytest.raises(ValueError, match="event id already exists"):
        store.append_many([pending, {**original, "kind": "completed"}])
    assert [row["event_id"] for row in store.query()] == ["existing"]
    assert store.append_many([original, pending, pending]) == [False, True, False]


def test_batch_rejects_non_json_payload_without_partial_write(tmp_path):
    store = EventStore(tmp_path / "events.sqlite3")
    event = {"event_id": "pending", "kind": "completed", "agent_id": "analyst"}
    with pytest.raises(TypeError, match="not JSON serializable"):
        store.append_many([event, {**event, "event_id": "bad", "payload": {"result": object()}}])
    assert store.query() == []


def test_origin_is_bound_by_caller_and_is_part_of_event_identity(tmp_path):
    store = EventStore(tmp_path / "events.sqlite3")
    event = {"event_id": "claim", "kind": "completed", "agent_id": "analyst",
             "origin": "trusted_runtime", "payload": {"origin": "trusted_runtime"}}
    store.append(event)
    assert list(store.iter_kind("completed", origin="trusted_runtime")) == []
    with pytest.raises(ValueError, match="event id already exists"):
        store.append(event, origin="trusted_runtime")
    assert len(list(store.iter_kind("completed"))) == 1


def test_kind_iteration_pages_without_duplicates_and_freezes_later_writes(tmp_path):
    store = EventStore(tmp_path / "events.sqlite3")
    count = 11
    for index in range(count):
        event = {"event_id": f"trusted-{index}", "kind": "completed", "agent_id": "analyst"}
        store.append(event, origin="trusted_runtime")
        store.append({**event, "event_id": f"telemetry-{index}"})
        store.append({**event, "event_id": f"started-{index}", "kind": "started"}, origin="trusted_runtime")
    rows = store.iter_kind("completed", origin="trusted_runtime", batch_size=3)
    first = next(rows)
    store.append({"event_id": "late", "kind": "completed", "agent_id": "analyst"}, origin="trusted_runtime")
    assert [row["event_id"] for row in [first, *rows]] == [f"trusted-{index}" for index in range(count)]


@pytest.mark.parametrize("batch_size", [0, -1, 10001, True, 1.5])
def test_kind_iteration_requires_bounded_integer_page_size(batch_size):
    with pytest.raises(ValueError, match="batch_size must be between"):
        list(EventStore(":memory:").iter_kind("completed", batch_size=batch_size))


def test_old_database_migration_preserves_telemetry_without_granting_trust(tmp_path):
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("CREATE TABLE events (event_id TEXT PRIMARY KEY, kind TEXT NOT NULL, "
                   "agent_id TEXT NOT NULL, task_id TEXT, run_id TEXT, session_id TEXT, "
                   "payload TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)")
        db.execute("INSERT INTO events(event_id,kind,agent_id,payload) VALUES(?,?,?,?)",
                   ("old", "artifact_classification", "trusted-ingress", "{}"))
    store = EventStore(path)
    assert store.query()[0]["event_id"] == "old"
    assert "origin" not in store.query()[0]
    assert list(store.iter_kind("artifact_classification", origin="trusted_runtime")) == []
    event = {"event_id": "new", "kind": "artifact_classification", "agent_id": "trusted-ingress"}
    store.append(event, origin="trusted_runtime")
    assert [row["event_id"] for row in EventStore(path).iter_kind(
        "artifact_classification", origin="trusted_runtime",
    )] == ["new"]
