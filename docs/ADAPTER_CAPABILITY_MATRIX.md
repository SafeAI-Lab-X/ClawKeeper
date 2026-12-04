# Adapter Capability Matrix

Checked against the integration checkout on 2026-12-04, based on upstream
`6e51b2a`. “Implemented” means inspected code, not a completed real-host run.
A decision enforces only when its host waits for and honors it before handoff.

| Path | Observation and identity | Before execution | Before content delivery | Recovery | Validation scope |
| --- | --- | --- | --- | --- | --- |
| Trusted coordination broker/runner | Task/run/session/Agent and lineage bound by trusted local calls; runtime-origin events. | Implemented grants, membership, isolation, generation and shared default guards. | Implemented result scans/replacement, stale-result fencing and SQLite outbox policy. | Managed branch invalidation/checkpoints; live grants, members and checkpoint bodies must be registered after restart. | Deterministic protocol and actual SQLite receipt checks; complete Python regression passed 1495 tests with two optional Hermes skips. This verifies offline compatibility; real models and complete Agent hosts remain unverified. |
| MCP `GatewayServer` | Context-local metadata snapshot and call/result checks; metadata is not authenticated identity. | Shared guards and required Judge; only `continue` invokes handler. Finite configured check deadlines. | Scans before return; strings may be replaced, unsupported structured replacement blocks. Returns frozen scanned JSON. | None. | Handler/context/output and actual SDK serializer tests pass under MCP 2.3.0. SDK 1.x and a deployed MCP client/transport remain unverified. |
| Hermes adapter | Host task/run/Agent/session and tool-call IDs are forwarded when available; accepted calls retain identity for late callbacks. `_emit` updates an attached profiler, not Watcher execution history or coordination EventStore. | Required pre-tool guards are bounded; unavailable/invalid Watcher decisions and ambiguous installed identities block. Depends on host support/enforcement. Start callback cannot enforce. | No replacement/block of the result consumed by the model; post scans only observe. | No Hermes context rebuild. | Local tests exercise routing, error handling, identity and callback phases. Import/fake-host tests do not establish actual AIAgent/model/tool execution; real-host run not performed here. |
| OpenClaw JS shim | Tool name/arguments/cwd and provided context before a call; no completed-tool receipts. | Hook→HTTP path checks explicit `toolCallChecked`, validates decision and defaults to fail-closed on transport failure. Explicit fail-open config weakens this. | No post-tool hook. | None. | Current-source round trip ran on 2026-12-04: 7 passed, 0 failed against a real temporary loopback HTTP server (Node 24.18.0), exit code 0; server reaped. This is shim/HTTP validation, not a complete OpenClaw host run. |
| Watcher client/daemon | History and intent partition by session/task/run/Agent. Evaluations are proposed/denied; local host receipts are separately marked started/completed/failed. | Advisory; consuming host must enforce. Guard collection uses a finite deadline and blocks on errors; the post-filter cannot turn failed checks into allow. Malformed remote decisions become ask. | No general delivery gate. | None. | Local protocol checks only; no real Watcher-model/host loop run. Receipts are bounded in-memory observations, not durable or remotely authenticated execution evidence. |
| Optional RAPS model pilot | Dedicated model-only grants bind exact scope/Agent and endpoint; original task grants remain required. All roles share one call/token/cost reservation ledger. | P-R1/P-R2 use the trusted runner and mandatory gates; unknown usage pauses later dispatch. | Output scanning, original-data transform checks and the protected local outbox. | P-R2 uses the same trusted checkpoint/replacement path; missing conditions pause. | Default is offline dry-run. Fake SDK checks exercise the local engine/tools/outbox; actual API calls remain zero. No P-R0 live comparison or real-host validation. |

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

## Hermes and Watcher enforcement limits

- Hermes binds available identity from the installed host and checks conflicting
  hook metadata. Task/run/Agent IDs absent from a legacy host remain absent;
  forwarding IDs does not authenticate a remote producer. Accepted tool-call IDs
  preserve their original identity across later callbacks and host task changes.
- Shared pre-tool and approval routers select one installed Agent or block
  ambiguous matches. An unknown foreign session with no installed pre-tool
  callback is ignored before Watcher I/O; that session is outside protection.
  Installing one Agent does not protect every session in the process.
- Required pre-tool checks use bounded fail-closed guard handling. Watcher
  `ask`/`deny`, malformed decisions, hook exceptions and rule-sync failures block
  the installed pre-tool path. The approval path accepts only valid Judge and
  host approval decisions. The host must still honor these decisions.
- Start/complete callbacks preserve the host's callbacks and tolerate profiler
  failures. Profiler payloads explicitly mark started/completed; completion
  observation leaves task success unknown. Observer return values, exceptions
  or post-tool block findings cannot block or replace the model's tool result.
- Watcher client transport failures default to `ask`. Explicit
  `on_unavailable="allow"` remains a legacy transport-only opt-out; it weakens
  protection and is not suitable for a mandatory gate. Invalid response bodies
  always become `ask`, including when that transport opt-out is selected.
- Watcher deterministic collection uses bounded shared guards, records failed
  checks as blocking unknowns, and prevents a model allow from overriding them.
  A Watcher decision still requires host enforcement and cannot replace the
  runner/MCP's own mandatory checks.
- Watcher history separates proposed/denied evaluation records from explicit
  local host started/completed/failed observations. History and intent are
  partitioned by session/task/run/Agent. Local receipts require identity fields
  and detect retained duplicate conflicts, but are bounded, in-memory and not
  durable; caller-supplied IDs are not authentication. No HTTP execution-receipt
  endpoint exists, and Hermes observers do not automatically feed this history.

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

Real parser dependencies are installed. On 2026-12-04 the complete Python suite
ran on a host with working socket/fork/thread support: **1495 passed, 2 skipped
in 63.67 seconds, exit code 0**. See the
[JUnit result](../artifacts/raps_v1/20261204/resumed-full-pytest.xml) and current
[acceptance record](../artifacts/raps_v1/20261204/host-verified/acceptance.json).
The skips are `tests/test_hermes_adapter.py:18` (`hermes-agent not installed`)
and `tests/test_hermes_plugin_hook.py:17` (cannot import `hermes_cli.plugins`
because `hermes_cli` is absent). This establishes compatibility across the
available offline Python suite, not real Hermes, complete OpenClaw host, or
real-model validation.

The 2026-12-03 result of 1132 passed, one upstream fork-test failure reproduced
on the exact baseline, and two Hermes skips remains historical evidence. Earlier
sandbox socket/HTTP failures and approval-service disconnections are preserved;
they no longer describe the current complete Python regression as blocked. The
deterministic v3 comparison and mechanism probes retain frozen source
`bc48f59f972f186c37cb03be5d25888e0e9f3639` and their existing results.

The current-source OpenClaw shim/HTTP round trip also ran on 2026-12-04:
**7 passed, 0 failed**, Node 24.18.0, exit code 0. The temporary loopback server
was reaped. The [log](../artifacts/raps_v1/20261204/host-verified/openclaw-shim.log)
and [execution record](../artifacts/raps_v1/20261204/host-verified/openclaw-shim.json)
capture the result and commands. The
[reproduction helper](../artifacts/raps_v1/20261204/host-verified/run_openclaw_shim.py)
uses this machine's VS Code Server Node executable by absolute path; adjust it
on another machine. This verifies the existing shim and actual HTTP boundary,
not a complete OpenClaw Agent host. Earlier artifacts retain their historical scope.

Socket/thread behavior inside the restricted sandbox differs from a normal host.
Missing optional Hermes dependencies and any skips must be reported separately.
Fake provider/host checks establish local protocol behavior only. The optional
model pilot extends fake SDK coverage through actual local tools and SQLite,
but actual model API calls remain zero and real Hermes/OpenClaw hosts unverified.
The evolving executed-check inventory is in the
[progress record](../CLAWKEEPER_2_0_PROGRESS.md). Static inspection, unit checks,
historical artifacts and real-host execution are distinct evidence.

## Required delivery checks and tool snapshots (2026-12-04 follow-up)

The coordination Keeper now has a finite `keeper_timeout_s` (default 2 seconds).
Only `None` or strictly validated, scope-bound SecurityEvidence is accepted.
Invalid/failed/timed-out checks pause delivery and produce unknown evidence;
they neither reward reputation nor manufacture isolation or recovery proof.
Late worker results cannot write into the broker.

TrustedToolRunner freezes JSON arguments before pre-guards, then freezes results
before content scanning. Classification, artifact content/hash and downstream
delivery refer to that scanned value, with separate mutable copies where needed.
Opaque objects and nonfinite JSON numbers fail closed; convert supported custom
results inside the trusted handler. The experimental control runner shares this
representation boundary. This does not undo already completed tool side effects.
