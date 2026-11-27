"""FastAPI HTTP surface — the bridge to non-Python adapters.

The OpenClaw JS plugin (and any other non-Python adapter) consumes this
to delegate decisions to the Python core. All endpoints accept the same
shape the JS modules already produce / consume, so adapters can forward
their existing payloads with minimal translation.

Endpoints:
  GET  /v1/health                — liveness + version
  POST /v1/judge                 — judge one forwarded context
  POST /v1/event                 — persist telemetry and return its retry ID
  GET  /v1/events                — query saved telemetry by task/run/session
  POST /v1/audit                 — startup / on-demand audit
  POST /v1/scan/logs             — log scan
  POST /v1/scan/skill            — skill scan
  POST /v1/maintenance/harden    — backup + auto-fix
  POST /v1/maintenance/rollback  — restore latest (or named) backup
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from clawkeeper_core import __version__
from clawkeeper_core.audit import create_audit_context, run_audit
from clawkeeper_core.event_store import EventIdConflictError, EventStore
from clawkeeper_core.judge import Judge
from clawkeeper_core.maintenance import harden, rollback
from clawkeeper_core.scanner import scan_logs_for_security_risks, scan_skill

app = FastAPI(title="clawkeeper-core", version=__version__)
_judge = Judge()
_event_store = EventStore(Path(os.environ.get(
    "CK_EVENT_DB", str(Path.cwd() / ".clawkeeper" / "events.sqlite3")
)).expanduser())


# ── Health ─────────────────────────────────────────────────────────────────


@app.get("/v1/health")
def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


# ── Judge ──────────────────────────────────────────────────────────────────


class JudgePayload(BaseModel):
    """Flexible JSON shape mirroring the JS `judgeForwardedContext` input.

    The JS plugin already builds this dict — we forward it verbatim. The
    Pydantic model is permissive (`extra = "allow"`) so adapters can add
    fields without breaking us.
    """

    model_config = {"extra": "allow"}

    mode: str | None = None
    requestId: str | None = None
    forwardedContext: dict[str, Any] | None = None
    policy: dict[str, Any] | None = None


@app.post("/v1/judge")
async def judge(payload: JudgePayload) -> dict[str, Any]:
    return await _judge.evaluate_async(payload.model_dump(exclude_none=False))


# ── Persisted telemetry ──────────────────────────────────────


class EventPayload(BaseModel):
    model_config = {"extra": "allow"}

    kind: str = Field(min_length=1)
    event_id: str | None = Field(default=None, min_length=1)
    agent_id: str | None = Field(default=None, min_length=1)
    task_id: str | None = None
    run_id: str | None = None
    session_id: str | None = None
    payload: dict[str, Any] | None = None


@app.post("/v1/event")
def event(event_payload: EventPayload) -> dict[str, str | bool]:
    event_dict = event_payload.model_dump(exclude_none=True)
    event_id = str(event_dict.get("event_id") or uuid4())
    event_dict["event_id"] = event_id
    event_dict.setdefault("agent_id", "unattributed")
    # The public HTTP endpoint has no cross-process authentication protocol.
    # Caller-asserted identity is telemetry metadata, not a trusted runtime binding.
    event_content = dict(event_dict.get("payload") or {})
    event_content["identity_binding"] = "unverified_http_claim"
    event_dict["payload"] = event_content
    try:
        _event_store.append(event_dict)
    except EventIdConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return {"ok": True, "event_id": event_id}


@app.get("/v1/events")
def events(
    task_id: str | None = None,
    run_id: str | None = None,
    session_id: str | None = None,
    limit: Annotated[int, Query(ge=1, le=10000)] = 1000,
) -> dict[str, Any]:
    return {"events": _event_store.query(task_id=task_id, run_id=run_id, session_id=session_id, limit=limit)}


# ── Audit ──────────────────────────────────────────────────────────────────


class AuditPayload(BaseModel):
    stateDir: str
    strictMode: bool = False


@app.post("/v1/audit")
async def audit(payload: AuditPayload) -> dict[str, Any]:
    ctx = await create_audit_context(Path(payload.stateDir), {"strictMode": payload.strictMode})
    return await run_audit(ctx)


# ── Maintenance ────────────────────────────────────────────────────────────


class HardenPayload(BaseModel):
    stateDir: str


@app.post("/v1/maintenance/harden")
async def maintenance_harden(payload: HardenPayload) -> dict[str, Any]:
    return await harden(Path(payload.stateDir))


class RollbackPayload(BaseModel):
    stateDir: str
    backupName: str | None = None


@app.post("/v1/maintenance/rollback")
async def maintenance_rollback(payload: RollbackPayload) -> dict[str, Any]:
    return await rollback(Path(payload.stateDir), payload.backupName)


# ── Scanners ───────────────────────────────────────────────────────────────


class LogScanPayload(BaseModel):
    records: list[dict[str, Any]]


@app.post("/v1/scan/logs")
async def scan_logs(payload: LogScanPayload) -> dict[str, Any]:
    return await scan_logs_for_security_risks(payload.records)


class SkillScanPayload(BaseModel):
    path: str
    stateDir: str | None = None
    rulesPath: str | None = None


@app.post("/v1/scan/skill")
async def scan_skill_endpoint(payload: SkillScanPayload) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    if payload.stateDir:
        opts["stateDir"] = payload.stateDir
    if payload.rulesPath:
        opts["rulesPath"] = payload.rulesPath
    return await scan_skill(payload.path, opts)


# ── Entry point ────────────────────────────────────────────────────────────


def main() -> None:
    import uvicorn

    uvicorn.run("clawkeeper_core.server:app", host="127.0.0.1", port=7474, reload=False)


if __name__ == "__main__":
    main()
