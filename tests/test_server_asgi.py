from __future__ import annotations

import asyncio
from http import HTTPStatus
from threading import Event

import httpx
import pytest

from clawkeeper_core import server
from clawkeeper_core.event_store import EventStore


@pytest.fixture
async def event_api(tmp_path, monkeypatch):
    store = EventStore(tmp_path / "events.sqlite3")
    monkeypatch.setattr(server, "_event_store", store)
    transport = httpx.ASGITransport(app=server.app, raise_app_exceptions=False)
    async with httpx.AsyncClient(transport=transport, base_url="http://in-process") as client:
        yield client, store


@pytest.mark.asyncio
@pytest.mark.parametrize(("message", "expected"), [
    ("Stop the build, please.", "stop"),
    ("Please, cancel the build.", "stop"),
    ("请立刻停止。", "stop"),
    ("立即取消当前任务！", "stop"),
    ("不要停止，继续执行", "continue"),
    ("Don't stop the build, please.", "continue"),
    ("Please stop by the office.", "continue"),
])
async def test_judge_recognizes_user_cancellation_before_a_tool_call(event_api, message, expected):
    client, _ = event_api
    response = await client.post("/v1/judge", json={
        "forwardedContext": {"messages": [{"role": "user", "content": message}]},
        "toolCall": {"toolName": "read_file", "params": {"path": "README.md"}},
    })
    assert response.status_code == HTTPStatus.OK
    assert response.json()["decision"] == expected
    if expected == "stop":
        assert response.json()["stopReason"] == "user_requested_stop"


@pytest.mark.asyncio
async def test_event_receipt_retry_conflict_and_partition_query(event_api):
    client, store = event_api
    event = {
        "event_id": "event-1", "kind": "completed", "agent_id": "analyst",
        "task_id": "t1", "run_id": "r1", "session_id": "s1",
        "payload": {"result_ref": "artifact-1", "identity_binding": "trusted"},
    }
    first = await client.post("/v1/event", json=event)
    duplicate = await client.post("/v1/event", json=event)
    conflict = await client.post("/v1/event", json={**event, "payload": {"result_ref": "other"}})
    assert first.status_code == duplicate.status_code == HTTPStatus.OK
    assert first.json() == duplicate.json() == {"ok": True, "event_id": "event-1"}
    assert conflict.status_code == HTTPStatus.CONFLICT
    for task, run, session in [("t1", "r2", "s2"), ("t2", "r1", "s1")]:
        await client.post("/v1/event", json={
            "kind": "completed", "task_id": task, "run_id": run, "session_id": session,
        })
    response = await client.get("/v1/events", params={"task_id": "t1", "run_id": "r1", "session_id": "s1"})
    assert response.status_code == HTTPStatus.OK
    row, = response.json()["events"]
    assert row["payload"] == {"result_ref": "artifact-1", "identity_binding": "unverified_http_claim"}
    assert EventStore(store.path).query(task_id="t1", run_id="r1", session_id="s1") == [row]


@pytest.mark.asyncio
@pytest.mark.parametrize("agent_field", [{}, {"agent_id": None}])
async def test_generated_id_and_legacy_missing_agent(event_api, agent_field):
    client, store = event_api
    event = {"kind": "started", **agent_field}
    response = await client.post("/v1/event", json=event)
    assert response.status_code == HTTPStatus.OK
    event_id = response.json()["event_id"]
    assert isinstance(event_id, str) and event_id
    retry = await client.post("/v1/event", json={**event, "event_id": event_id})
    assert retry.json() == response.json()
    row, = store.query()
    assert row["agent_id"] == "unattributed"
    assert row["event_id"] == event_id


@pytest.mark.asyncio
async def test_storage_failure_never_acknowledges_success(event_api, monkeypatch):
    client, store = event_api

    def fail(_event):
        raise OSError("private disk diagnostic")

    monkeypatch.setattr(store, "append", fail)
    response = await client.post("/v1/event", json={"kind": "started"})
    assert response.status_code == HTTPStatus.INTERNAL_SERVER_ERROR
    assert "private disk diagnostic" not in response.text
    assert store.query() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("field", ["kind", "event_id", "agent_id"])
async def test_empty_explicit_identity_is_rejected(event_api, field):
    client, store = event_api
    response = await client.post("/v1/event", json={"kind": "started", field: ""})
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY
    assert store.query() == []


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [0, -1, 10001])
async def test_query_invalid_limit_is_a_client_error(event_api, limit):
    client, _ = event_api
    response = await client.get("/v1/events", params={"limit": limit})
    assert response.status_code == HTTPStatus.UNPROCESSABLE_ENTITY


@pytest.mark.asyncio
async def test_waiting_event_write_does_not_block_judge(event_api, monkeypatch):
    client, store = event_api
    entered, release = asyncio.Event(), Event()
    loop = asyncio.get_running_loop()
    append = store.append

    def slow_append(event):
        loop.call_soon_threadsafe(entered.set)
        if not release.wait(timeout=2):
            raise TimeoutError("test write timed out")
        return append(event)

    monkeypatch.setattr(store, "append", slow_append)
    pending = asyncio.create_task(client.post("/v1/event", json={"kind": "started"}))
    try:
        await asyncio.wait_for(entered.wait(), timeout=1)
        response = await asyncio.wait_for(client.post("/v1/judge", json={
            "mode": "local", "forwardedContext": {
                "messages": [{"role": "user", "content": "stop the build"}],
            },
        }), timeout=1)
        assert response.status_code == HTTPStatus.OK
        assert response.json()["decision"] == "stop"
    finally:
        release.set()
        receipt = await pending
    assert receipt.status_code == HTTPStatus.OK
