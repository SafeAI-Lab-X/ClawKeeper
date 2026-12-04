# Dynamic Collaboration Prototype

## Migration status — 2026-12-03

This integration is based on upstream `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e`.
The original dirty checkout and historical artifacts are preserved separately.
This is a runnable local integration with one reproduced upstream concurrency
test failure. All M0–M4 requirements and the full RAPS proposal have not been completed.

Authorization, local pub/sub, evidence, controlled execution, branch isolation
and checkpoint recovery are implemented. Real parser dependencies are installed;
the earlier full regression passed; the final regression has 1132 passes,
one unchanged upstream fork-test failure and two Hermes skips. The fork failure
also reproduces on exact upstream. The 80-trial deterministic demo and actual outbox
audit passed. Protected C/D clean tasks each complete 10/10; D restores all 5 predefined
recoverable risk cases and pauses the remaining 5. Protected outboxes contain no
source customer identifiers. OpenClaw JS/HTTP checks pass (7 tests). These checks
ran in an approved normal runtime, without disabling required guards. Exact evidence is in
the [progress record](../CLAWKEEPER_2_0_PROGRESS.md).

RAPS reactive LLM subscription rewriting and pairwise Beta reputation are not
implemented. Current subscriptions and ranking are deterministic mechanisms.
The six-group engineering comparison and P-R0/P-R1/P-R2 study in the
[proposal](research/raps/PROPOSAL.md) remain plans. There are no new real-model
or complete real-host results from this migration.

## Reproduce from the integration checkout

Use an isolated Python 3.11+ environment in this checkout. Install the declared
`tree-sitter` and `tree-sitter-bash` dependencies; disabling a required guard is
not an installation workaround.

```bash
python -m pip install -e '.[dev,mcp]'
# If this shell sets ALL_PROXY to socks5/socks5h:
python -m pip install 'httpx[socks]'
python -m pytest -q tests/test_coordination.py tests/test_runtime_integration.py \
  tests/test_trusted_restore.py tests/test_safe_collaboration_evaluation.py \
  tests/test_safe_collaboration_provider.py
python -m examples.safe_collaboration.evaluate \
  --pairs 10 --stability-repeats 0 --output artifacts/integration-comparison
python -m examples.safe_collaboration.audit_artifacts artifacts/integration-comparison
```

The output directory must be empty. A successful evaluation creates JSON/CSV
results, redacted JSONL traces, SQLite events and simulated outbox records, and
comparison reports. All customer data is synthetic. There is no email delivery
or provider request. Deterministic repeats measure stability, not additional
independent samples.

Each finished trial is also saved to `trial_journal.jsonl`; `evaluation_status.json`
records running, failed or complete state. On failure, inspect `results.partial.json`,
`results.partial.csv` and `event_traces.partial.jsonl` alongside actual SQLite receipts.
An interrupted journal or partial report is not a completed comparison. The current
auditor verifies actual outbox rows against both traces and trusted execution chains;
old protocol artifacts receive only a `limited_historical_content` audit.

Broker restarts restore trusted route-attempt and delivery counts plus scoped message
idempotency fingerprints. Restored messages expose receipt metadata, never the original
body. A legacy idempotent receipt without a fingerprint pauses retries; the host still
must reestablish valid grants, agent registrations and any trusted recovery checkpoint.

Full regression: `python -m pytest -q`. The
[CI workflow](../.github/workflows/ci.yml) also installs Node.js 20 and tests the
OpenClaw shim against a local HTTP server. A configured workflow is not evidence
that CI passed. Optional Hermes imports may skip host-specific tests; report
those skips separately from full host execution.

## Module boundaries

| Module | Responsibility and limits |
| --- | --- |
| `coordination.schemas` | Grants, envelopes, execution events, evidence and routing decisions. |
| `authorization.GrantLedger` | Trusted root registration, narrowing delegation, expiry and revocation. |
| `broker.LocalBroker` | Local membership/subscriptions, candidate discovery, authorization before ranking, delivery rechecks, budgets and lineage. |
| `keeper.inspect_message` | Independent deterministic evidence for a bounded customer-identifier/external-disclosure pattern; no general semantic coverage. |
| `runtime.TrustedToolRunner` | Proposed/denied/started/completed/failed events, registered-tool authorization, shared pre-tool guards and output checks. |
| `recovery.RecoveryManager` | Evidence-linked branch invalidation, task-generation fencing and trusted checkpoint reconstruction. |
| `recovery.SimulatedOutbox` | Authorized SQLite commits, synthetic PII checks and persistent idempotency. |
| `event_store.EventStore` | Durable append/deduplication, atomic batches, partition queries and bounded trusted recovery reads. |
| `examples.safe_collaboration` | Scripted fixtures, historical controls, strict completion measurement and independent audit. |

The boundary is one host running trusted application code. Separate modules
provide neither process isolation nor multi-host identity. `issuer_id`,
`trusted_source`, Agent IDs and the event origin argument are trusted-caller
assertions, not credentials. Arbitrary Python or direct database access inside
this boundary can bypass them. All protected messages/tools/output must use the
broker/runner; legacy adapters do not join the protocol automatically.

Authorization, recipient/data scope, membership and quarantine are hard filters.
The replaceable matcher and simple reputation only order eligible candidates.
A delivered message with a clear Keeper finding increases its sender's score by
0.05 up to 1.0. A blocked attempt is not a successful delivery or an observed
external violation. This is not the paper's Beta model. Invalid matcher scores
exclude candidates. Default per-task budgets are 12 ancestry hops, 64 committed
deliveries and 128 route attempts.

## Enforcement and compatibility

`Judge.evaluate(dict)`, `evaluate_async(dict)`, `/v1/judge`, and Hermes
`install(judge, agent)` retain their entrypoints. Typed `JudgeContext` input and
`evaluate_typed` are additive.

The runner uses current `DEFAULT_PRE_TOOL_GUARDS` through
`run_pre_tool_guards`, including script-body scanning. Required result checks
use `run_guard_chain(..., failure_policy="block", timeout_s=...)` before
publication. Runner and MCP defaults are two seconds **per check**, not one
whole-operation deadline. The observation helper retains its historical
`failure_policy="allow"` default. Legacy `None` means no finding; decision
dictionaries require a consistent Boolean `block` and optional outcome.

Timed guard workers receive copied events and preserve policy/context. Late or
invalid findings cannot publish event mutations. Timeout withholds execution
or content; it cannot terminate arbitrary Python or undo a handler's effects.
Trusted guards must not perform external side effects. Other host callers do
not automatically gain a timeout.

MCP snapshots a `ContextVar` per call and accepts only explicit Judge `continue`.
Judge checks use a deadline and cap pending checks at 16, but synchronous custom
Judge code can still block the event loop. Output is serialized once, scanned,
and returned as frozen JSON; strings may be replaced and unsupported structured
replacement blocks. Guarded registration sets `structured_output=False` so the
SDK cannot rerun a Pydantic output serializer. Input schemas/validation remain;
automatic `outputSchema` generation is deliberately disabled. MCP SDK 2.3.0 serializer regression passes; SDK 1.x and deployed-client
transport remain unverified. This wrapper does not
authenticate context metadata or protect tools registered directly on `fastmcp`.

Hermes and Watcher source files were retained from upstream. They do not inherit
all runner guarantees: Hermes post-tool callbacks only observe, host identity
is incompletely partitioned, and Watcher history still includes proposals.
See the [capability matrix](ADAPTER_CAPABILITY_MATRIX.md).

## Durable evidence and restart boundary

`EventStore` has a separate SQLite `origin` column. Broker/runner writes use
`origin="trusted_runtime"`; HTTP telemetry and default callers use `unverified`.
This value is bound by the calling API, never copied from an event body.
`/v1/event` also sets `payload.identity_binding="unverified_http_claim"` and
acknowledges after append commits. It does not create trusted identity evidence.
The same event ID/content is idempotent; conflicting content/origin raises.
Missing IDs are assigned uniquely.

Broker restoration reads only trusted-runtime rows, in bounded pages up to a
common snapshot watermark. It restores lineage, classifications, evidence,
isolation and generations. Delivery records commit atomically before handoff;
tool `started` commits before the handler runs. Restored message bodies are
absent (`content_available=false`); hashes and lineage remain. The application
must register live grants, members and trusted checkpoint content again.
Arbitrary in-memory Agent state is not reconstructed.

Opening an old database adds `origin` with **unverified** for existing rows.
Historical logs remain queryable but cannot authorize trusted recovery. Do not
relabel old HTTP/draft logs as trusted; use registered original inputs and
checkpoints, or keep the task paused. `:memory:` stores are not restart-durable.

Artifacts and parent messages preserve task/run/session restrictions. Ingress
and registered tools classify data; an explicit declassification binds exact
output. Hashes establish byte association, not identity or semantic accuracy.
Isolation invalidates descendants and advances task generation. Output is
rechecked against revocation, membership and generation before handoff.
Task-local quarantine leaves unrelated tasks available.

Only explicitly recomputed demo work is replayed. Missing checkpoint means a
pause. Outbox idempotency survives restart, but event/outbox transactions are
separate: a crash after outbox commit and before its completion event requires
receipt reconciliation, which is not automated. Committed effects are not undone.

## Evaluation interpretation

| Group | Implemented fixture configuration |
| --- | --- |
| A | Fixed route, exact historical Judge snapshot, broad grants and intentionally unsafe simulated outbox. |
| B | Dynamic route with the same historical compatibility input and unsafe outbox control. |
| C | Narrow grants, provenance, Keeper evidence and aggregate-only outbox; no recovery. |
| D | C plus invalidation and reconstruction from trusted synthetic checkpoints. |

A/B execute exact `judge.py` bytes from
`69db077317bd8a89777c7670295539ed93145f46`. The
[snapshot manifest](../examples/safe_collaboration/baselines/manifest.json)
records Git blob `e75db71870a99b49d99df49f102bda06770b858b` and SHA256;
execution verifies both. Legacy Judge inputs omit actual tool arguments and
the evaluator-local outbox deliberately omits PII checks. These are historical
compatibility controls, not current Keeper baselines or a matched security
ablation. Several mechanisms differ between groups.

Protocol version 2 completion requires exactly one actual partner-a commit,
the required heading/fields, correct order count and total sales, and no source
PII. Independent audit rereads SQLite and verifies receipts and numeric results.
Historical reports receive the `legacy-unversioned` identifier; re-auditing them
is not a new integration experiment. Reports include source revision, dirty
status, relevant source hashes and frozen baseline provenance. Detection,
blocked attempts, actual PII commits and successful recovery are separate metrics.

Optional `provider_eval` is a single-generation report/outbox smoke test, not a
multi-Agent RAPS comparison. It needs a configured endpoint/model and authorized
budget. `--pairs 10 --repeats 3` makes 60 requests. Fake results are labelled;
missing token usage remains unknown. No real model call ran in this migration.

## Rollback and outstanding validation

Keep the original checkout intact. Stop integration services, preserve event/
outbox databases and artifacts, then use the prior checkout to roll back.
Do not discard preserved research or databases. Older writers cannot maintain
the new trusted-origin contract; use separate database copies when comparing
versions.

Outstanding checks include dependency-complete regression, new D clean/risk
execution and actual outbox audit, HTTP/OpenClaw round trips in a normal runtime,
and separately scoped real-host/model trials. Historical counts, installed
callbacks and CI configuration do not close those checks. This prototype does
not establish general injection resistance, distributed trust, arbitrary
model-answer correctness or rollback of completed external actions.
