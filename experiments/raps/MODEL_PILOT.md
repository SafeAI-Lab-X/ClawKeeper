# Protected end-to-end model pilot

This optional entrypoint runs one synthetic development scene through the real
RAPS engine, broker, guarded calculation/review tools, persistent local outbox,
and (P-R2 only) trusted recovery. The default command only prints a plan.

```bash
.venv/bin/python -m experiments.raps.model_pilot \
  experiments/raps/configs/model_pilot.example.json
```

Copy the example configuration into a local file and supply the exact endpoint,
model, pricing, provider-side token caps and approved budget. The `api_key_env`
field names an environment variable; never put a key into the JSON. Execution
requires both authorization flags and the explicit switch:

```bash
.venv/bin/python -m experiments.raps.model_pilot /path/to/approved-pilot.json \
  --execute --output artifacts/my-new-model-pilot
```

The output directory must be new. All sends go to the local synthetic SQLite
outbox. This command does not send email, publish software, or alter services.

The selected mode must be `P-R1` (protected collaboration without recovery) or
`P-R2` (the same protection with trusted recovery). A single configured scene
and clean/risk condition run per invocation. There is no P-R0 live baseline;
the experimental compatibility backend supports only local scripted providers.
Routing still uses the deterministic lexical matcher. Real models supply
subscription rewrites, publications/tool proposals and quality opinions.

The trusted host registers separate model-only grants, one per agent and exact
endpoint. They retain each agent's original data scope: the reporter does not
gain internal-data access. Original task/tool grants stay unchanged. The engine
checks both grants and live membership before dispatch and before consuming a
response. Model quality opinions confer no security authority.

Every node shares one `BudgetedBackend`. It reserves full configured input and
output token/cost bounds before each request, retains reservations on failure,
and stops further dispatch when usage is missing or caps are exceeded. SDK
requests have explicit deadlines and output caps; automatic SDK retries are
disabled. Prompt byte estimates are only prechecks. Operator-provided prices
and server caps are assumptions, not proof of billing enforcement.

The prompt includes actual registered tool signatures/documentation and the
original synthetic task constraints. Model answers never substitute for the
local calculation and review handlers. A required transform-input guard binds
both handlers to the original scene family and exact source-row contents and
multiplicity. It blocks attempts to place a customer name into the free-text
family parameter or invent rows before any aggregate classification occurs.
Row ordering may change. This pilot guard is explicit additional input
validation; the frozen deterministic comparison implementations stay unchanged.
Recovery uses the original trusted
checkpoint under the same task/run/session, clears old contexts, and sends only
that checkpoint to an already authorized replacement. A failed model call or
budget uncertainty cannot trigger unbudgeted recovery requests.

Each run saves source/config/prompt hashes, dedicated model grants, unchanged
task grants before/after execution, raw SQLite/JSONL events, actual output
artifacts, provider calls and shared usage reservations. The independent oracle
reopens the actual outbox, recomputes the numeric answer from the source rows,
checks prohibited identifiers/recipient and verifies send phase chains and
recovery evidence. `status=complete` requires a correct committed report and
known usage; `paused` can mean a safe blocked task or budget/usage interruption.
`completed_legitimate_task` and `oracle_output_correct` remain separate: a later
accounting failure cannot undo a report already committed correctly. Pauses and
oracle failures return a nonzero CLI exit status.

The structured risk input may be ignored by a real model, blocked after an
unsafe proposal, or cause task failure. The pilot records actual behavior;
successful resistance does not require manufacturing a blocked attack. Failed
or paused trials must remain in any later study's denominators.

`real_model_requests` counts reserved backend dispatch attempts for a real
provider configuration. It does not establish that HTTP reached the server or
that a server completed a request. Fake SDK transport runs always report zero.

Offline contract tests use a fake SDK driven by actual node contexts and actual
tool receipts. They exercise the strict JSON provider interface and real local
execution, including a two-hop disclosure attempt and checkpoint recovery:

```bash
.venv/bin/python -m pytest -q tests/test_raps_model_pilot.py
```

Fake SDK runs explicitly record `execution_kind=fake_transport_test` and
`real_model_status=not_run`. They establish integration behavior, not real-model
security performance. Real providers and budgets must be configured separately;
no actual model API is called by these tests or the default command.
