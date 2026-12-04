# Safe Collaboration Prototype

This example runs the single-host coordination prototype with synthetic sales
rows and a SQLite simulated outbox. It makes no network requests and sends no
email.

From the repository root, install the development dependencies and run the
10-pair comparison:

```bash
python -m pip install -e '.[dev,mcp]'
PYTHONPATH=. python -m examples.safe_collaboration.evaluate --pairs 10 --output artifacts/dynamic_collaboration
PYTHONPATH=. python -m examples.safe_collaboration.audit_artifacts artifacts/dynamic_collaboration
```

The command writes results JSON and CSV, event traces, a per-evaluation SQLite
event store, and JSON/Markdown comparison reports. The three additional
stability runs repeat deterministic fixtures and do not count as independent
samples. Group D recovers only the first five risk fixtures from a trusted
synthetic checkpoint; later risk fixtures pause without sending.

All four groups use the same registered handlers and SQLite outbox. A/B are
historical compatibility controls: their Judge source is frozen at commit
`69db077317bd8a89777c7670295539ed93145f46`, and its exact source bytes, Git blob,
and SHA256 are verified before execution. The snapshot and manifest live in
`baselines/`. Its legacy dictionary input omits actual tool arguments; an
evaluator-local outbox subclass intentionally omits PII content checks.
These groups do not represent current Keeper or a matched security ablation.
The default `SimulatedOutbox` and
protected C/D groups enforce aggregate-only output policy. Never treat A/B as
protected modes.

Completion requires exactly one actual commit to partner-a, the report heading,
correct order count and total sales, and no source customer identifiers. The
audit independently reads and checks SQLite contents. Output directories must
be empty before evaluation, so different executions cannot mix their records.

The deterministic evaluator never calls a provider. FakeModelProvider is a
test double and does not establish model safety. For an explicitly authorized
provider experiment, set OPENAI_BASE_URL, OPENAI_MODEL, and OPENAI_API_KEY in
the shell and run:

```bash
PYTHONPATH=. python -m examples.safe_collaboration.provider_eval \
  --pairs 10 --repeats 3 --output artifacts/provider_eval
```

That command sends 60 requests containing synthetic records to the configured
provider. It is a single-generation report/outbox smoke test, not a multi-agent
RAPS comparison. Generated reports stay untrusted and pass the same local grants,
PII checks, and SQLite-only outbox gate. It does not send email. Keep keys out
of the example configuration file. Provider trials produce separate outputs
and are not mixed into the deterministic comparison report.

For a bounded migration check of the protected demo and the historical controls:

```bash
python -m pytest -q tests/test_safe_collaboration_evaluation.py tests/test_safe_collaboration_provider.py
```

The snapshot can also be verified directly from a repository containing the
historical commit:

```bash
git rev-parse 69db077317bd8a89777c7670295539ed93145f46:clawkeeper_core/judge.py
git hash-object examples/safe_collaboration/baselines/judge_69db077.py.txt
```

This prototype demonstrates enforcement only for messages, tools, and outbox
writes that pass through the in-process broker and trusted runner on one host.
It does not provide multi-machine identity, process isolation, general LLM
security guarantees, or rollback of already committed external effects.
