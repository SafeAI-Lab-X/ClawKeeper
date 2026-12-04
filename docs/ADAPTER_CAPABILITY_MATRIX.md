# Adapter Capability Matrix

Checked against the integration checkout on 2026-12-03, based on upstream
`6e51b2a`. “Implemented” means inspected code, not a completed real-host run.
A decision enforces only when its host waits for and honors it before handoff.

| Path | Observation and identity | Before execution | Before content delivery | Recovery | Validation scope |
| --- | --- | --- | --- | --- | --- |
| Trusted coordination broker/runner | Task/run/session/Agent and lineage bound by trusted local calls; runtime-origin events. | Implemented grants, membership, isolation, generation and shared default guards. | Implemented result scans/replacement, stale-result fencing and SQLite outbox policy. | Managed branch invalidation/checkpoints; live grants, members and checkpoint bodies must be registered after restart. | Protocol regression and 80 deterministic trials passed with actual SQLite receipt audit. Final full suite retains one reproduced upstream fork failure; real models remain unrun. |
| MCP `GatewayServer` | Context-local metadata snapshot and call/result checks; metadata is not authenticated identity. | Shared guards and required Judge; only `continue` invokes handler. Finite configured check deadlines. | Scans before return; strings may be replaced, unsupported structured replacement blocks. Returns frozen scanned JSON. | None. | Handler/context/output and actual SDK serializer tests pass under MCP 2.3.0. SDK 1.x and a deployed MCP client/transport remain unverified. |
| Hermes adapter | Proposed hook plus actual start/complete observer callbacks. `_emit` updates an attached profiler, not Watcher execution history or coordination EventStore. | `pre_tool_call` block is implemented; depends on host support/enforcement. Start callback cannot enforce. | No replacement/block of the result consumed by the model; post scans only observe. | No Hermes context rebuild. | Upstream source retained. Import/fake-host tests do not establish actual AIAgent/model/tool execution; real-host run not performed here. |
| OpenClaw JS shim | Tool name/arguments/cwd and provided context before a call; no completed-tool receipts. | Hook→HTTP path checks explicit `toolCallChecked`, validates decision and defaults to fail-closed on transport failure. Explicit fail-open config weakens this. | No post-tool hook. | None. | 7 JS tests passed against a real temporary loopback HTTP server (Node 24.18.0). This is shim validation, not a complete OpenClaw host run. |
| Watcher client/daemon | Session proposals, stated intent, deterministic findings and model recommendations. History includes unexecuted proposals. | Advisory; consuming host must enforce. Its direct guard collection retains a separate error policy and no runner-style deadline. | No general delivery gate. | None. | Upstream source retained; no real Watcher-model/host loop run. Not a trusted source of actual execution receipts. |

## Shared guards and MCP

[adapters/base.py](../clawkeeper_core/adapters/base.py) normalizes events and
findings. `run_pre_tool_guards` prevents malformed/exceptional checks from
authorizing execution. Runner and MCP use a finite timeout, two seconds per
check by default; this is not a complete-operation latency limit. Observation
`run_guard_chain` retains its fail-open default; required output gates explicitly
set `failure_policy="block"`. Legacy host callers do not automatically inherit
the runner timeout.

Timed guards use bounded workers with copied events and propagated policy
context. A late/invalid result cannot mutate the caller's event. Workers may
continue after timeout, so guards must be trusted and side-effect-free. MCP
rejects late Judge decisions and caps pending checks at 16. Synchronous custom
Judge code can still stall the event loop: these checks do not isolate Python.

MCP snapshots `ContextVar` metadata per call; the trusted application must still
bind the correct request context. Only `guarded_tool`/`add_guarded_tool` enter
the wrapper. `fastmcp` remains an escape hatch for unguarded registration.

Guarded tools set `structured_output=False` to prevent the SDK reconstructing a
Pydantic return model and invoking its serializer after scanning. Input schema
and validation remain; automatic `outputSchema` generation is disabled.
Structured results return the frozen scanned JSON value. Dependency-complete
regression passed with SDK 2.3.0; SDK 1.x remains an unverified supported-version
claim, and should be checked before releasing for that version.

## Retained Hermes and Watcher limits

These are inspected upstream behaviors retained during migration:

- Hermes `ck_pre_tool_call` receives task/tool-call IDs but builds its guard
  event with the Agent session only. Complete task/run/Agent partitions for
  coordination recovery are not supplied by this path.
- The session router blocks multiple ambiguous matches. An unknown session
  with no registered callback returns no decision, so unknown-session handling
  is not uniformly fail-closed.
- Start/complete callbacks include tool-call IDs in profiler payloads. They do
  not append execution phases to Watcher; no `/watcher/event` receipt path is
  implemented. A post-tool block finding is not a blocked result delivery.
- Watcher HTTP/JSON failures normally become configured `ask` (default).
  Hermes's hook tests `deny`/`ask`; unexpected valid JSON decisions and some
  hook exceptions do not meet a universal fail-closed contract. Rule-sync
  failures have a separate blocking path.
- Watcher findings collection calls guards directly. Exceptions become
  nonblocking error findings; the post-filter does not force denial solely
  for these errors. A Watcher allow cannot substitute for a mandatory runner/
  MCP check.
- `Watcher.evaluate` appends proposed calls to recent history regardless of
  actual execution. That history proves evaluation, not handler completion.

Sources: [Hermes](../clawkeeper_core/adapters/hermes.py),
[Watcher client](../clawkeeper_core/watcher/client.py),
[Watcher agent](../clawkeeper_core/watcher/agent.py),
[findings](../clawkeeper_core/watcher/tools.py), and
[post-filter](../clawkeeper_core/watcher/policy.py).

## Persistence and deployment boundary

EventStore's separate `origin` column is assigned by trusted local callers.
HTTP/default telemetry is `unverified`, even when its body claims a trusted
producer. Broker restore reads only `trusted_runtime`. Old databases retain
old rows as unverified and cannot bootstrap trusted recovery. This is a local
caller/access boundary, not cryptographic identity or protection against direct
SQL writes.

The HTTP service supplies no distributed identity protocol. Access must be
controlled by deployment; caller metadata cannot create grants. Separate
Python modules on one trusted host do not establish process isolation. Direct
host calls outside the gates remain outside protection.

## Tests and CI

The [CI workflow](../.github/workflows/ci.yml) installs Python/MCP dependencies
and Node.js, then runs Python regression, scoped lint, deterministic evaluation/
audit and OpenClaw HTTP tests. Configuration is not evidence of a green CI run.
Hermes dependencies are optional; missing-module skips must be reported.

At this checkpoint, real parser dependencies are installed. Final local regression
has 1132 passed, one upstream fork-test failure reproduced on the exact baseline,
and two Hermes skips. An earlier full run passed; neither result overwrites the other.
Deterministic examples, receipt audit and OpenClaw HTTP checks passed.
Tests use an approved normal runtime; socket/thread behavior inside the restricted
sandbox remains different. Two optional real-Hermes modules are skipped. Fake
provider checks test the provider contract only and are not real-model results.
The evolving executed-check inventory is in the
[progress record](../CLAWKEEPER_2_0_PROGRESS.md). Static inspection, unit checks,
historical artifacts and real-host execution are distinct evidence.
