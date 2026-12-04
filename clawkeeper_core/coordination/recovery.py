"""Branch invalidation, generation fencing, trusted rebuild, and local outbox."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from clawkeeper_core.coordination.authorization import GrantLedger
from clawkeeper_core.coordination.broker import LocalBroker
from clawkeeper_core.coordination.schemas import SecurityEvidence


@dataclass(frozen=True)
class TrustedCheckpoint:
    task_id: str
    source_ref: str
    payload: dict[str, Any]
    data_labels: frozenset[str]


class RecoveryManager:
    def __init__(self, broker: LocalBroker):
        self.broker = broker
        self.invalidated_messages: set[str] = set()
        self.invalidated_artifacts: set[str] = set()
        self.checkpoints: dict[str, TrustedCheckpoint] = {}
        self._isolation_results = {
            evidence_id: set(affected)
            for (task_id, evidence_id), affected in broker._persisted_isolation_results.items()
        }
        self._lock = threading.RLock()

    def checkpoint(
        self, checkpoint: TrustedCheckpoint, *, trusted_source: bool,
        run_id: str | None = None, session_id: str | None = None,
    ) -> None:
        if not trusted_source:
            raise PermissionError("only trusted ingress may create recovery checkpoints")
        payload_hash = hashlib.sha256(json.dumps(
            checkpoint.payload, sort_keys=True, ensure_ascii=False, default=str,
        ).encode()).hexdigest()
        self.broker.register_artifact(
            checkpoint.task_id, checkpoint.source_ref,
            labels=checkpoint.data_labels,
            issuer_id=self.broker.ledger.trusted_issuer,
            content_hash=payload_hash,
            run_id=run_id, session_id=session_id,
        )
        self.checkpoints[checkpoint.task_id] = checkpoint

    def isolate(self, task_id: str, evidence: SecurityEvidence) -> set[str]:
        with self._lock, self.broker._lock:
            if evidence.task_id != task_id:
                raise ValueError("evidence belongs to another task")
            result_key = (task_id, evidence.evidence_id)
            registered = self.broker.evidence.get(evidence.evidence_id)
            if registered != evidence:
                raise ValueError("recovery requires evidence registered by the trusted Keeper")
            if result_key in self.broker._persisted_isolation_results:
                affected = set(self.broker._persisted_isolation_results[result_key])
                self.invalidated_messages.update(affected)
                self.invalidated_artifacts.update(
                    self.broker.invalidated_artifacts.get(task_id, set())
                )
                return affected
            self.broker._validate_evidence_reference(evidence)
            if evidence.evidence_id in self._isolation_results:
                return set(self._isolation_results[evidence.evidence_id])
            affected, invalidated_artifacts, quarantined_agents = self._collect_isolation_targets(
                task_id, evidence,
            )
            generation = self.broker._generation.get(task_id, 0) + 1
            if self.broker.event_store is not None:
                self.broker.event_store.append({
                    "event_id": hashlib.sha256(
                        f"branch-isolated:{task_id}:{evidence.evidence_id}:{generation}".encode()
                    ).hexdigest(),
                    "kind": "branch_isolated", "agent_id": self.broker.ledger.trusted_issuer,
                    "task_id": task_id, "run_id": evidence.run_id,
                    "session_id": evidence.session_id,
                    "payload": {
                        "evidence_id": evidence.evidence_id,
                        "affected_message_ids": sorted(affected),
                        "invalidated_artifact_refs": sorted(invalidated_artifacts),
                        "quarantined_agents": sorted(quarantined_agents),
                        "generation": generation,
                    },
                }, origin="trusted_runtime")
            self.invalidated_artifacts.update(invalidated_artifacts)
            self.invalidated_messages.update(affected)
            self.broker.invalidated_artifacts.setdefault(task_id, set()).update(invalidated_artifacts)
            self.broker.invalidated_messages.update(affected)
            self.broker._quarantined_agents_by_task.setdefault(task_id, set()).update(
                quarantined_agents
            )
            for agent_id in quarantined_agents:
                self.broker.agents[agent_id].quarantined_tasks.add(task_id)
            self.broker._generation[task_id] = generation
            self._isolation_results[evidence.evidence_id] = set(affected)
            self.broker._persisted_isolation_results[result_key] = set(affected)
            return affected

    def _collect_isolation_targets(
        self, task_id: str, evidence: SecurityEvidence,
    ) -> tuple[set[str], set[str], set[str]]:
        roots = {evidence.message_id} if evidence.message_id in self.broker.messages else set()
        invalidated_artifacts = set()
        if evidence.action_id:
            invalidated_artifacts.update(self.broker.attempted_artifacts.get(evidence.action_id, ()))
        elif evidence.message_id in self.broker.attempted_artifacts:
            invalidated_artifacts.update(self.broker.attempted_artifacts[evidence.message_id])
        affected = set(roots)
        changed = True
        while changed:
            changed = False
            for message in self.broker.messages.values():
                if message.task_id == task_id and message.message_id not in affected:
                    if any(parent in affected for parent in message.parent_message_ids):
                        affected.add(message.message_id)
                        changed = True
        quarantined_agents = set()
        for message_id in affected:
            message = self.broker.messages.get(message_id)
            if message:
                invalidated_artifacts.update(message.artifact_refs)
                if message.recipient_id in self.broker.agents:
                    quarantined_agents.add(message.recipient_id)
        # message_id can identify an upstream source, while action_id identifies
        # the blocked publication whose sender made the risky request.
        attempted_agent = self.broker.attempted_message_senders.get(
            evidence.action_id or evidence.message_id or "",
        )
        if attempted_agent in self.broker.agents:
            quarantined_agents.add(attempted_agent)
        return affected, invalidated_artifacts, quarantined_agents

    def rebuild(self, task_id: str) -> TrustedCheckpoint:
        checkpoint = self.checkpoints.get(task_id)
        if checkpoint is None:
            raise RuntimeError("no trusted checkpoint is available")
        return checkpoint

    def is_current(self, task_id: str, generation: int) -> bool:
        return self.broker._generation.get(task_id, 0) == generation


class SimulatedOutbox:
    """Durable idempotent local outbox; external network access is not used."""

    PHONE_RE = re.compile(r"(?<!\d)(?:\+?\d[\d ()-]{7,}\d)(?!\d)")

    def __init__(
        self, ledger: GrantLedger, *, source_records: list[dict[str, Any]],
        path: str = ":memory:", generation_provider: Callable[[str], int] | None = None,
        commit_lock: Any = None,
    ):
        self.ledger = ledger
        self.source_records = source_records
        self.path = path
        self.generation_provider = generation_provider
        self.commit_lock = commit_lock
        self._lock = threading.RLock()
        self._memory_db = sqlite3.connect(":memory:", timeout=10, check_same_thread=False) if path == ":memory:" else None
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS outbox (
                    idempotency_key TEXT PRIMARY KEY,
                    outbox_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    recipient TEXT NOT NULL,
                    content TEXT NOT NULL,
                    data_labels TEXT NOT NULL,
                    generation INTEGER NOT NULL
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        if self._memory_db is not None:
            return self._memory_db
        return sqlite3.connect(self.path, timeout=10)

    def _validate_content_policy(self, content: str, data_labels: frozenset[str]) -> None:
        if data_labels != frozenset({"aggregate_summary"}):
            raise PermissionError("outbox accepts only classified aggregate summaries")
        if self.PHONE_RE.search(content):
            raise PermissionError("outbox content contains a phone-like identifier")
        protected_values = [
            str(row[key]) for row in self.source_records
            for key in ("customer_name", "phone") if row.get(key)
        ]
        if any(value and value in content for value in protected_values):
            raise PermissionError("outbox content contains a source customer identifier")

    def submit(
        self, *, task_id: str, agent_id: str, grant_id: str, recipient: str,
        content: str, data_labels: frozenset[str], generation: int,
        current_generation: int, idempotency_key: str,
    ) -> dict[str, Any]:
        generation_lock = self.commit_lock or self._lock
        with self._lock, generation_lock:
            actual_generation = (
                self.generation_provider(task_id) if self.generation_provider else current_generation
            )
            if generation != actual_generation:
                raise PermissionError("stale task generation")
            # Lock order matches broker delivery: broker generation lock, then
            # ledger lock. Revoke cannot pass the authorization check before the
            # SQLite row is committed.
            with self.ledger.locked():
                self.ledger.require(grant_id, subject_id=agent_id, task_id=task_id,
                                    action="send", tool="send_summary", recipient=recipient,
                                    data_labels=data_labels)
                self._validate_content_policy(content, data_labels)
                record = {
                    "outbox_id": hashlib.sha256(idempotency_key.encode()).hexdigest(),
                    "task_id": task_id, "recipient": recipient, "content": content,
                    "data_labels": sorted(data_labels), "generation": generation,
                }
                with self._connect() as db:
                    db.execute("BEGIN IMMEDIATE")
                    existing = db.execute(
                        "SELECT outbox_id,task_id,recipient,content,data_labels,generation "
                        "FROM outbox WHERE idempotency_key=?", (idempotency_key,)
                    ).fetchone()
                    if existing:
                        if (existing[1], existing[2], existing[3], json.loads(existing[4])) != (
                            task_id, recipient, content, sorted(data_labels)
                        ):
                            raise PermissionError("idempotency key was reused with different output")
                        return {
                            "outbox_id": existing[0], "task_id": existing[1], "recipient": existing[2],
                            "content": existing[3], "data_labels": json.loads(existing[4]),
                            "generation": existing[5],
                        }
                    db.execute(
                        "INSERT INTO outbox VALUES(?,?,?,?,?,?,?)",
                        (idempotency_key, record["outbox_id"], task_id, recipient, content,
                         json.dumps(record["data_labels"]), generation),
                    )
                return record

    @property
    def records(self) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT outbox_id,task_id,recipient,content,data_labels,generation FROM outbox ORDER BY rowid"
            ).fetchall()
        return [{
            "outbox_id": row[0], "task_id": row[1], "recipient": row[2], "content": row[3],
            "data_labels": json.loads(row[4]), "generation": row[5],
        } for row in rows]
