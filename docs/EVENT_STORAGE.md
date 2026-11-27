# Local event receipts

`POST /v1/event` now saves telemetry in SQLite before returning
`{"ok": true, "event_id": "..."}`. Configure the database with `CK_EVENT_DB`;
its default is `.clawkeeper/events.sqlite3` under the server's working directory.
Database initialization errors stop startup; write errors return no success receipt.
SQLite writes run in FastAPI's worker thread so lock waits do not block the async Judge route.

Send `kind`, optional `event_id`, `agent_id`, `task_id`, `run_id`, `session_id`,
and custom content inside `payload`. Unrecognized top-level fields are accepted
for compatibility but not stored. Missing/null `agent_id` is saved as
`unattributed`; explicitly empty kind or identity fields return HTTP 422.

Generate and retain an event ID before the first request if retries matter.
The same ID and stored content return the same receipt without another row;
changed content returns HTTP 409. Without an ID, the server generates and
returns one. If that first response is lost, retry deduplication is not possible.
Separate requests without IDs are distinct events.

Read saved events with `GET /v1/events?task_id=t1&run_id=r1&session_id=s1&limit=100`.
Filters are optional and combined; results use insertion order. The limit defaults
to 1,000 and accepts 1–10,000. The Python `EventStore` provides single-event
`append` and bounded `query`; committed records survive reopening the file.
`:memory:` is supported for ephemeral tests only.

This is local telemetry, not authenticated evidence. Every HTTP event receives
`payload.identity_binding="unverified_http_claim"`, overriding a caller's value.
Do not restore trusted authorization or recovery state from these records.
The server binds loopback by default; the query route has no per-agent access
control. Payloads are stored without redaction: submit artifact references,
not credentials or raw private data.

The existing response's `ok` field and optional agent identity are preserved;
clients comparing the entire response must accept the added `event_id`.
`/v1/judge` is unchanged. Revert the HTTP commit before the store commit to roll
back; database files are retained. Copy a database while the server is stopped
if its history must be kept.

```bash
python -m pytest -q tests/test_event_store.py tests/test_server_asgi.py tests/test_server.py tests/test_judge.py
```

The tests cover durable retries, ID conflicts, concurrent writes, connection
cleanup, query filters, storage failure, compatibility, and Judge responsiveness.
ASGI tests exercise the application in process, not a live host or JS adapter.
