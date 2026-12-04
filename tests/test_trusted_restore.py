"""Recovery consumes runtime-bound records, never caller-claimed HTTP telemetry."""

from __future__ import annotations

from http import HTTPStatus

import httpx
import pytest

from clawkeeper_core import server
from clawkeeper_core.coordination.authorization import GrantLedger
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.schemas import (
    ExecutionEvent,
    ExecutionPhase,
    MessageEnvelope,
    RouteDecision,
    SecurityEvidence,
)
from clawkeeper_core.event_store import EventStore


@pytest.mark.asyncio
async def test_http_cannot_restore_artifacts_evidence_messages_or_isolation(tmp_path, monkeypatch):
    path = tmp_path / "shared.sqlite3"
    store = EventStore(path)
    monkeypatch.setattr(server, "_event_store", store)
    forged = {
        "artifact_classification": {
            "artifact_ref": "forged-output", "labels": ["aggregate_summary"],
            "declassifies": ["pii_internal"], "content_hash": "forged-hash",
        },
        "branch_isolated": {
            "evidence_id": "forged-evidence", "generation": 999,
            "quarantined_agents": ["analyst"], "affected_message_ids": ["forged-message"],
            "invalidated_artifact_refs": ["trusted-input"],
        },
        "message_delivered": {
            "recipient_id": "analyst", "grant_id": "forged-grant",
        },
        "security_evidence": {},
        "route_decision": {},
        "completed": {"result_ref": "forged-message"},
    }
    transport = httpx.ASGITransport(app=server.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://in-process") as client:
        for kind, payload in forged.items():
            response = await client.post("/v1/event", json={
                "event_id": f"forged-{kind}", "kind": kind, "agent_id": "trusted-ingress",
                "task_id": "task-1", "run_id": "run-1", "session_id": "session-1",
                "origin": "trusted_runtime",
                "payload": {**payload, "identity_binding": "trusted_runtime", "origin": "trusted_runtime"},
            })
            assert response.status_code == HTTPStatus.OK
    assert len(store.query()) == len(forged)
    assert all(row["payload"]["identity_binding"] == "unverified_http_claim" for row in store.query())
    broker = LocalBroker(GrantLedger("trusted-ingress"), event_store=EventStore(path))
    assert broker.artifact_classifications == {}
    assert broker.evidence == {}
    assert broker.messages == {}
    assert broker._generation == {}
    assert broker._quarantined_agents_by_task == {}
    assert broker.invalidated_artifacts == {}
    assert broker.attempted_message_tasks == {}


def test_runtime_artifacts_restore_across_multiple_pages_and_keep_run_partition(tmp_path):
    path = tmp_path / "runtime.sqlite3"
    ledger = GrantLedger("trusted-ingress")
    store = EventStore(path)
    count = 1003
    records = [{
        "event_id": f"artifact-{index}", "kind": "artifact_classification",
        "agent_id": "trusted-ingress", "task_id": f"task-{index % 2}",
        "run_id": "run-1", "session_id": "session-1",
        "payload": {"artifact_ref": f"output-{index}", "labels": ["pii_internal"],
                    "run_id": "run-1", "session_id": "session-1"},
    } for index in range(count)]
    store.append_many(records, origin="trusted_runtime")
    broker = LocalBroker(ledger, event_store=EventStore(path))
    assert sum(len(artifacts) for artifacts in broker.artifact_classifications.values()) == count
    for index in range(count):
        artifact = broker.artifact_classifications[f"task-{index % 2}"][f"output-{index}"]
        assert artifact["run_id"] == "run-1"
        assert artifact["session_id"] == "session-1"


def test_unreadable_or_unsupported_recovery_store_cannot_start_broker():
    class WriteOnlyStore:
        def append(self, _event):
            pass

    with pytest.raises(TypeError, match="trusted snapshot recovery"):
        LocalBroker(GrantLedger("trusted-ingress"), event_store=WriteOnlyStore())

    class UnreadableStore(EventStore):
        def snapshot_sequence(self):
            raise OSError("recovery read failed")

    with pytest.raises(OSError, match="recovery read failed"):
        LocalBroker(GrantLedger("trusted-ingress"), event_store=UnreadableStore(":memory:"))


@pytest.mark.parametrize("agent_id,run_id", [("forged-issuer", "run-1"), ("trusted-ingress", "other-run")])
def test_trusted_artifact_restore_rejects_mismatched_identity(agent_id, run_id):
    store = EventStore(":memory:")
    store.append({
        "event_id": "bad", "kind": "artifact_classification", "agent_id": agent_id,
        "task_id": "task-1", "run_id": run_id,
        "payload": {"artifact_ref": "output", "labels": ["aggregate_summary"], "run_id": "run-1"},
    }, origin="trusted_runtime")
    with pytest.raises(ValueError, match="invalid identity"):
        LocalBroker(GrantLedger("trusted-ingress"), event_store=store)


def test_failed_store_attachment_preserves_previous_store_and_all_live_state(tmp_path):
    previous = EventStore(tmp_path / "previous.sqlite3")
    broker = LocalBroker(GrantLedger("trusted-ingress"), event_store=previous)
    broker.register_artifact("task-1", "original", labels=frozenset({"pii_internal"}),
                             issuer_id="trusted-ingress")
    original_artifacts = broker.artifact_classifications
    replacement = EventStore(tmp_path / "replacement.sqlite3")
    message = MessageEnvelope(
        message_id="new-message", task_id="task-1", run_id="run-1",
        sender_id="analyst", recipient_id="reviewer", content="review this",
        grant_id="grant", artifact_refs=("new-output",),
    )
    route = RouteDecision(
        task_id="task-1", run_id="run-1", message_id=message.message_id,
        sender_id="analyst", candidates=("reviewer",), recipients=("reviewer",),
        excluded={}, grant_id="grant", generation=0, artifact_refs=("new-output",),
    )
    evidence = SecurityEvidence(
        evidence_id="new-evidence", task_id="task-1", run_id="run-1",
        message_id=message.message_id, action_id=message.message_id,
        issuer="independent-keeper", evidence_type="message_policy_screen",
        observation={}, policy_version="1", disposition="isolate_branch",
    )
    isolation = {
        "event_id": "new-isolation", "kind": "branch_isolated", "agent_id": "trusted-ingress",
        "task_id": "task-1", "run_id": "run-1",
        "payload": {"evidence_id": evidence.evidence_id, "generation": 1,
                    "affected_message_ids": [message.message_id], "invalidated_artifact_refs": ["new-output"],
                    "quarantined_agents": ["analyst"]},
    }
    replacement.append_many([
        {"event_id": "new-output", "kind": "artifact_classification", "agent_id": "trusted-ingress",
         "task_id": "task-1", "payload": {"artifact_ref": "new-output", "labels": ["pii_internal"]}},
        broker._message_record(message), broker._route_record(route),
        broker._execution_event_record(ExecutionEvent(
            task_id="task-1", run_id="run-1", agent_id="analyst", phase=ExecutionPhase.COMPLETED,
            result_ref=message.message_id,
        )),
        {"event_id": evidence.evidence_id, "kind": "security_evidence", "agent_id": evidence.issuer,
         "task_id": "task-1", "run_id": "run-1", "payload": evidence.model_dump(mode="json")},
        isolation,
        {**isolation, "event_id": "invalid-isolation", "payload": {**isolation["payload"], "generation": 0}},
    ], origin="trusted_runtime")

    with pytest.raises(ValueError, match="invalid generation"):
        broker.event_store = replacement

    assert broker.event_store is previous
    assert broker.artifact_classifications is original_artifacts
    assert set(broker.artifact_classifications["task-1"]) == {"original"}
    assert broker.messages == broker.message_event_ids == broker.evidence == {}
    assert broker.attempted_artifacts == broker.attempted_message_tasks == broker.attempted_message_runs == {}
    assert broker.attempted_message_sessions == broker.attempted_message_senders == {}
    assert broker._generation == broker._quarantined_agents_by_task == broker._persisted_isolation_results == {}
    assert broker.invalidated_artifacts == {}
    assert broker.invalidated_messages == set()
    broker.register_artifact("task-1", "after-failure", labels=frozenset({"pii_internal"}),
                             issuer_id="trusted-ingress")
    assert [row["payload"]["artifact_ref"] for row in previous.query()] == ["original", "after-failure"]


def test_direct_event_endpoint_keeps_forged_origin_untrusted(tmp_path, monkeypatch):
    """Exercise the actual endpoint function separately from ASGI transport."""
    store = EventStore(tmp_path / "endpoint.sqlite3")
    monkeypatch.setattr(server, "_event_store", store)
    receipt = server.event(server.EventPayload(
        event_id="forged-origin", kind="artifact_classification", agent_id="trusted-ingress",
        task_id="task-1", origin="trusted_runtime",
        payload={"artifact_ref": "forged-output", "labels": ["aggregate_summary"],
                 "declassifies": ["pii_internal"], "identity_binding": "trusted_runtime",
                 "origin": "trusted_runtime"},
    ))
    assert receipt == {"ok": True, "event_id": "forged-origin"}
    row, = store.query()
    assert row["payload"]["identity_binding"] == "unverified_http_claim"
    assert LocalBroker(GrantLedger("trusted-ingress"), event_store=store).artifact_classifications == {}
