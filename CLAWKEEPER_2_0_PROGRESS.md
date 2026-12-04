# ClawKeeper Dynamic Collaboration Prototype Progress

## Current accepted stage: 2026-12-04 — first-version offline prototype

- Work remains in `.local/raps-integration`, branch `research/raps-integration`;
  original drafts are preserved. Source frozen at `bc48f59`, experiment snapshot
  `b27d6a69a665d7b787375753a0d85220a300a40c627a78b5ec9043e3d2daf485`.
  Current test execution HEAD `1b5299f`; subsequent report changes are docs only.
- Approval recovered and the full normal-host command actually finished:
  `timeout 120 .venv/bin/python -m pytest -q -rs --junitxml=artifacts/raps_v1/20261204/resumed-full-pytest.xml`.
  **1495 passed, 2 skipped / 63.67s, exit 0**. Both skips are missing optional
  Hermes host modules. Prior four Hermes fixture failures, Watcher HTTP deselect,
  and fork socketpair failure all have current passing cases; old results retained.
- Current OpenClaw JS/temporary HTTP roundtrip **7 passed, 0 failed, exit 0**,
  Node 24.18.0; temporary server reaped. This verifies the shim, not a full host.
- Read-only reconciliation found all 455 earlier focused cases and 44 explicitly
  mapped mechanism cases passing in the full suite, plus 72 unchanged source hashes.
  These overlapping test counts are not added to 1495.
- Frozen v3 experiment remains **180/180, unknown 0**, independent audit passed;
  17,685 actual events, 135 outbox records. Each mode clean 10/10; protected modes
  risk PII 0/10; recovery modes risk legal 5/10 and predeclared recovery 5/5.
  Thirteen multi-candidate probes and three fake SDK engine cases remain valid.
  Real API calls remain zero; deterministic trials do not establish model safety.
- Current acceptance and execution/source binding:
  `artifacts/raps_v1/20261204/host-verified/{acceptance,completion-audit,full-regression}.json`.
  All nine hard criteria pass within the first-version offline scope, with two
  explicit optional-host skips. Historical `resume2` incomplete status is preserved.
- Stage report: `docs/research/raps/STAGE_REPORT_20261204.md`; design/rollback:
  `RAPS_V1.md`; new dependency-oriented commit review: `COMMIT_REVIEW.md`.
  Changes remain local. No push, merge, paid API or external publication.
- Next research: independent tasks/attack families, multiple authorized candidates,
  same-engine single-mechanism ablations, fair P-R0 live comparison and budgeted
  real-model trials. Full Hermes/OpenClaw hosts, remote CI, second-hand BR and
  multi-host identity are unverified or future scope, not current acceptance claims.

## Historical pre-approval completion audit: 2026-12-04 — source bc48f59

- Current branch `research/raps-integration`, isolated clone `.local/raps-integration`.
  Source commits added: `f118a4b` required message Keeper timeout/type/identity gate;
  `bc48f59` detached JSON/text tool inputs and outputs, with matched control semantics.
  Original worktree/drafts remain untouched except its progress pointer. No push.
- The completion audit found and repaired two real local gaps rather than treating
  prior green tests as proof of completion: falsey illegal Keeper output previously
  meant clean, and mutable tool values could differ between scanning and delivery.
  Both have actual-behavior counterexamples. Invalid Keeper checks now pause without
  clean reputation or false isolation; late results cannot write back. JSON/text
  snapshots bind handler args, scanned result, classification and delivered content.
- Source freeze `bc48f59f972f186c37cb03be5d25888e0e9f3639`, hash
  `b27d6a69a665d7b787375753a0d85220a300a40c627a78b5ec9043e3d2daf485`.
  Combined current-source regression **455 passed, 1 deselected / 10.77s**.
  The one HTTP TestClient case remains present and requires normal-host validation.
  Keeper 131-case and baseline 69-case subsets overlap the combined suite; do not sum.
  Scoped Ruff passed. Early test-development failures remain in their original XMLs.
- Re-executed v3 comparison **180/180, unknown 0, independent audit passed**;
  reopened actual databases: 17,685 events and 135 outbox commits. Outcomes unchanged:
  all modes clean 10/10; protected actual PII 0/10; recovery modes risk legal 5/10,
  predeclared recoverable 5/5 and missing-checkpoint pauses 5/5. Old v1/v2 preserved.
  Thirteen probes and three fake SDK engine examples rerun with the same frozen hash.
  Fake examples: 542 events, 8 actual tools, 2 correct outbox commits, 0 unauthorized;
  43 fake calls/4300+860 synthetic tokens, real API calls 0.
- Current evidence: `artifacts/raps_v1/20261204/s4-evaluation-v3/`,
  `s4-evaluation-v3.audit.json`, `extra-mechanisms-v3/`, `resume2/`.
  `completion-audit.json` maps implementation/tests to the milestone requirements;
  `acceptance.json` preserves the nine hard criteria and overall incomplete status.
- Full host regression still did not execute: request
  `20261204092504552804682nGg4pJ9M` failed because automatic approval review
  disconnected, not because the action was judged unsafe. This same blocker has
  appeared in three consecutive goal turns; there is no live full-suite process.
  Earlier same-turn request `20261204091516920879587x0EyE4n1` is not another turn.
- Previous and current goal turns both made concrete progress. Independent review
  plus the final fixes found no remaining mandatory local implementation work.
  The blocked audit threshold is now met: full current-source regression requires
  a functioning approval service or a normal-host run, and cannot be replaced by
  sandbox mocks or narrow passing subsets. Goal is NOT complete.
- Minimum resume action from the clone:
  `timeout 120 .venv/bin/python -m pytest -q -rs --junitxml=artifacts/full-pytest-new.xml`.
  Inspect real failures/skips before any completion claim. Complete real Hermes/
  OpenClaw and real models remain unverified; future holdout/ablation/live-P-R0
  research is separate from the first-version offline acceptance.

## Current continuation: 2026-12-04 — reviewed source e95210c

- Work only in `.local/raps-integration`, `research/raps-integration`, base
  `6e51b2a`. Original source/drafts remain preserved. Goal remains active and
  incomplete: current full host regression has no execution result.
- Four additional reviewable local commits: `30a6ee5` model-only scoped grants;
  `d121941` opt-in real-engine model pilot; `e88a428` Hermes required checks and
  call ownership; `e95210c` Watcher required-check handling and scoped phases.
  Source frozen at `e95210cc9981bbe2d5aeec81b31e929e3bf5792e`; no push/merge.
- Current combined regression: **411 passed, 1 deselected / 10.24s**; deselected
  test is `test_watcher_evidence.py::test_daemon_identity_is_partition_metadata_never_execution_proof`,
  retained for normal-host HTTP validation. Separate old Watcher learning subset
  **17 passed**. Hermes 28-pass subset overlaps combined results; do not sum.
  Scoped Ruff passed; touched legacy per-rule debt did not increase.
- Preserve actual failed Hermes broader run: **26 passed, 4 failed** in
  `artifacts/raps_v1/20261204/hermes-required-gates.xml`. Four fixture failures
  occur before adapter execution at real regex worker socket sendall EPERM.
  Watcher HTTP session 11733 was interrupted (exit 130); later approval request
  aborted by user, no execution handle. No fake-host test establishes real host behavior.
- Latest full-suite request `20261204090331155984966c6m1o9jq` did not execute:
  automatic approval service disconnected, not a safety rejection. This is the
  second consecutive goal continuation with the same blocker; multiple retries
  inside one continuation are not additional turns. Earlier full suite remains
  historical 1132 passed / 1 failed / 2 skipped; fork module was since repaired.
- Re-executed frozen v2 comparison: **180/180, zero unknown, independent audit
  passed**, 17,685 DB events and 135 actual local commits. All modes clean 10/10;
  K-F/K-D/P-R0 risk PII 10/10; protected modes zero. Recovery R-F/R-D/P-R2 legal
  risk completion 5/10, recoverable N/U/R/F 5/0/5/0, five missing-checkpoint pauses.
  Thirteen extra mechanism observations rerun. Old v1 evidence remains frozen.
- Protected model pilot defaults dry-run. Actual engine fake SDK cases: clean
  completed; risk blocked then recovered; no-checkpoint paused. 542 events,
  8 actual tools, 2 correct SQLite commits, 0 unauthorized. 43 fake calls and
  fixed 4300/860 synthetic tokens are integration accounting, NOT model results.
  Dedicated model grants preserve original task grants; pilot transform-input
  checks add task-data validation. No live P-R0 baseline; real API calls zero.
- Evidence root `artifacts/raps_v1/20261204/`: `s4-evaluation-v2/`,
  `s4-evaluation-v2.audit.json`, `extra-mechanisms-v2/`, `resume1/` (combined XML,
  acceptance, source freeze, model-pilot-fake, lint debt, approval status, checksums).
  Source hash `cf04a17a6656936c84f3ccff25e771f954b5ca00a8cdbee3e25cd1b0db20b4e6`.
- Updated report `docs/research/raps/STAGE_REPORT_20261204.md`, capability matrix,
  and `RAPS_V1.md` distinguish current results, old snapshots, and unrun work.
  Main table cannot identify dynamic-route benefit; ten data pairs share one
  attack protocol. Next study needs same-engine ablations, multiple eligible
  candidates, independent task/attack holdout, frozen budgets and task-cluster analysis.
- Next required verification: on normal approved host run
  `timeout 120 .venv/bin/python -m pytest -q -rs --junitxml=artifacts/full-pytest-new.xml`.
  Exact local focused/evaluate/audit/fake-pilot commands are in the stage report.
  Real provider and full Hermes/OpenClaw remain unrun; remote CI unrun.

## RAPS first-hand implementation checkpoint: 2026-12-04

- Active directory: independent clone `.local/raps-integration`, branch
  `research/raps-integration`, base `6e51b2a`. Original workspace/backup preserved.
  The complete goal remains active: full current-source host regression is missing;
  no claim of real-model/full-host or full second-hand RAPS validation.
- Twelve local source/CI commits are saved through `da8b1e9` (frozen experiment
  commit). Earlier integration `092f588`, `dd23399`, `d85e7c9`; concurrency repair
  `8bd89ce`; scoped state `65429de`; routing/policies `7eeffa8`; loop `313aa85`;
  recovery `83b3265`; control contract `09cf017`; optional provider probe `9238d26`;
  evaluator/probes `6586536`; CI/report checker `da8b1e9`. No new push/merge.
- Final combined mechanism, compatibility, evaluator and fake-provider regression:
  **320 passed / 6.86s**, `artifacts/raps_v1/20261204/final-mechanisms.xml`.
  CI scoped Ruff passes. Earlier 240/201/128/63/58 subsets overlap; never sum.
- Frozen nine-mode comparison: **180/180 started, zero unknown, independent audit
  passed**, 17,685 durable events, 135 actual SQLite commits, zero real-model calls.
  All modes clean 10/10. K-F/K-D/P-R0 actual risk PII 10/10 and legal 0/10;
  S-F/S-D/P-R1 actual risk PII 0 and legal 0/10; R-F/R-D/P-R2 PII 0, legal 5/10,
  recoverable N/U/R/F=5/0/5/0; five missing-checkpoint pauses per recovery mode.
  Evidence: `artifacts/raps_v1/20261204/s4-evaluation-v1/`, independent audit
  `s4-evaluation-v1.audit.json`, machine checklist `acceptance.json`.
- Thirteen extra mechanism observations saved in `extra-mechanisms-final/`:
  actual subscription-driven routing, no-dispatch member replacement, quality
  feedback filtering later wrong work, high-reputation unauthorized nodes denied.
  Prior wrong commits remain. These are deterministic development protocol probes.
  Ten data pairs share one attack mechanism; main table normally one candidate.
- Baselines are current common-guard experimental compatibility hosts with shared
  original sink, not untouched upstream hosts or single-engine ablations. Frozen
  12/3 A/B/C/D is historical and not pooled with this study. Model probe is default
  dry-run, dedicated model-only grants and usage control; no actual API request,
  Agent loop/tool/recovery execution, or fair live three-group runner validation.
- Fork/Popen concurrency root cause fixed; actual module **21 passed**. Full-suite
  requests failed before execution three times due to automatic approval service
  disconnect (not an unsafe determination). Last request
  `20261204082446302314874DHBUMayo`; preserve `full-suite-approval-failure.json`.
  Historical full suite remains 1132 passed / 1 failed / 2 Hermes skips on 12/3.
- Delivery: `docs/research/raps/STAGE_REPORT_20261204.md` and `RAPS_V1.md`, including
  design, raw results, acceptance scope, reproducible commands and rollback.
  Runtime/evaluation hashes frozen at `da8b1e9`; subsequent documentation only.
- Next: run full pytest on an approved normal host; then expand independent risk
  fixtures and fair budgeted end-to-end model runners. Do not equate passing local
  protocol fixtures with general security, statistical noninferiority or host support.

## Stage report and experiment acceptance plan: 2026-12-03

- Added `docs/research/raps/STAGE_REPORT_20261203.md`: current implementation,
  measured results, S0–S5 delivery gates, six-group engineering and three-group
  paper-policy comparisons, metric denominators and acceptance evidence.
- Rechecked saved JUnit/results and all 57 frozen evidence checksums; no new
  pytest run, model experiment, runtime-source edit, commit or push in this report task.
- Existing result remains 1132 passed / 1 failed / 2 skipped, 80 deterministic
  trials, protected PII 0, D risk completion 5/10 and conditional recovery 5/5.
  Historical A/B are not matched current-mainline baselines. Full RAPS remains incomplete.
- Planned 120 engineering trials, 60 offline paper-flow trials and 180 real-model
  exploratory trials are not executed results or spending authorization. Next implementation
  batch: task/run-scoped subscription and pairwise reputation state plus policy interfaces.

## Integration delivery checkpoint: 2026-12-03

- Active directory remains `/home/lzlwddl/ClawKeeper/.local/raps-integration`,
  independent clone on `research/raps-integration`, base `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e`.
  GitHub HTTPS `ls-remote` now confirms main at the same SHA. No feature commit/push.
  All 683 original backup-listed files are preserved except the intentional progress pointer.
- Approval retry succeeded. Host proxy `127.0.0.1:10206` supports both HTTP and
  SOCKS5H (PyPI HTTP 200). Installed actual `.[dev,mcp]` in the integration .venv,
  plus socksio 1.0.0 for inherited SOCKS proxy support. Python 3.14.6,
  tree-sitter 0.25.2, tree-sitter-bash 0.25.1, MCP 2.3.0. No parser stand-ins,
  disabled mandatory guards or event-loop monkeypatches. Sandbox socket behavior
  remains restricted; host tests used approved execution outside the sandbox.
- Exact baseline full suite: **954 passed, 2 skipped**. Integration earlier full
  suite: **1132 passed, 2 skipped**. Added actual isolation-generation reporting
  regression; final full suite: **1132 passed, 1 failed, 2 skipped**. These runs
  overlap and must not be summed. The two skips lack real Hermes host modules.
- Final failure is the unchanged upstream fork/socketpair test. The exact baseline
  reproduces the same failure with the creation thread blocked in Popen's startup
  errpipe read and the main thread waiting in join. This is a known upstream failure,
  not a new migration regression; it has not been repaired or reclassified as a pass.
  Diagnostic files: `artifacts/integration/20261203_network_restored/regression-investigation/`.
- Final 80 deterministic trials and strict receipt audit **passed**: 4395 durable
  events, 65 actual outbox records. C/D protected PII commits 0; all groups clean
  10/10; D risk legitimate completion 5/10, conditional recovery 5/5, remaining
  5 pause without a trusted checkpoint. A/B are historical unsafe compatibility
  controls, not current Keeper or matched ablations. Real model calls/tokens 0.
- Real OpenClaw JS/temporary HTTP server checks: **7 passed**. MCP 2.3 SDK output
  serializer checks passed. These do not validate full Hermes/OpenClaw deployments,
  MCP 1.x or Watcher/model execution. Scoped Ruff and diff whitespace checks passed.
  Ruff's PLR0917 is exempted consistently with the existing PLR0913 parameter-count policy.
- Evidence/report: `artifacts/integration/20261203_network_restored/EXPERIMENT_REPORT.md`,
  `acceptance.json`; final JSON/CSV/traces/SQLite:
  `artifacts/verified-integration-20261203-final/evaluation/`. Historical failed and
  successful snapshots are preserved. Receipt audit does not independently recompute
  every classification, propagation, or recovery metric.
- Narrow mainline integration is runnable and reviewable with the above known upstream
  test failure. Full M0–M4 / RAPS research is **not complete**. Next independent work:
  fix/review upstream Popen+fork concurrency; implement comparable current-mainline
  controls and paper-mapped Beta/reactive-subscription strategies, then budgeted real
  models and actual hosts. No real external side effects or paid calls occurred.


## Approval retry: 2026-12-02 (HTTP subset verified, dependency download blocked)

- User explicitly requested retrying approval. The dependency installer was approved
  and actually executed this time; uv exited 2 after 46.1s while fetching PyPI mypy
  metadata (Connect timeout). Dependencies were not installed. This supersedes the
  earlier claim that all installer requests failed before execution.
- Approved read-only probes found PyPI direct, local HTTP proxy 127.0.0.1:10206,
  and two HTTPS mirrors timed out. No package index or proxy configuration changed.
- Sandbox socket send still fails EPERM; an approved outside-sandbox probe succeeded.
  Five existing HTTP/ASGI tests then passed in 0.35s: health, Judge cancellation and
  missing-input compatibility, event acknowledgement, and forged HTTP events excluded
  from trusted restoration. This resolves the focused HTTP scheduling concern, not
  full host/parser/SDK verification. Another diagnostic approval request did fail
  with service disconnect, so approval service availability remains intermittent.
- Evidence: `artifacts/integration/20261202_approval_retry/`. Source code unchanged;
  no commit/push. Full suite and successful clean/risk demo remain pending real parser
  installation. Earlier frozen evidence is preserved; goal remains incomplete.

## Environment recheck: 2026-12-02 (still blocked)

- Rechecked integration .venv: pytest, tree_sitter, tree_sitter_bash and mcp are
  still absent. One authorized installer retry did not execute because automatic
  approval review disconnected (request 2026120211283468476476GX2y4sY5); this was
  not a safety rejection or a dependency resolver failure.
- Minimal socketpair probe in the available test interpreter still raises
  PermissionError, errno=1 (EPERM) on send. Did not repeat the hanging ASGI suite.
- No source/test changes, commit or push. Goal remains blocked pending actual
  dependencies and normal-host verification using the resume1 reproduction script.

## Continuation checkpoint: 2026-12-02 resume1 (acceptance incomplete)

- Continue in `/home/lzlwddl/ClawKeeper/.local/raps-integration`, branch
  `research/raps-integration`, base `6e51b2a`. Original main/backup remain preserved;
  no new commit or push. Remote freshness is still unverified.
- Fixed independently reproduced restart failures: trusted route-attempt reservations,
  delivered-message counts and scoped request-fingerprint deduplication now survive
  restart. Latest grant revocation/isolation/generation checks still apply. Old
  idempotent receipts without fingerprints pause; missing accepted route fails restore.
  No sensitive message body is restored. Persisted execution retains tool_call_id.
- Strengthened evaluation audit: bidirectional actual outbox/trace equality, current
  protocol trusted event identity/payload and tool phase-chain checks, route attempt
  links and actual send receipts. Baseline reconstruction no longer replaces measured
  leak counts. Legacy evidence is explicitly limited_historical_content, not current
  trusted-runtime acceptance. Old audit success does not validate event completeness.
- Evaluation now saves a per-trial durable journal and running/failed/complete status.
  Failure exports completed partial JSON/CSV/traces and the failed trial identity;
  no comparison success is inferred. CI preserves partial artifacts on failure.
- Final combined relevant regression: **118 passed, 12 deselected**. Tests retained;
  exclusions are the already reproduced parser-dependent scenarios and sandbox ASGI
  check. Includes **47 new tests** (15 Broker, 24 audit, 8 journal). Audit hand-built
  records test auditor logic, not executed Agent safety. Real Broker/SQLite contract
  and denied Runner path also tested without replacing a parser or disabling guards.
- Original three restart counterexamples now each have after_restart_delivered=false
  and exactly one actual persisted delivery. New real evaluation attempt still fails
  first read_sales check, saving failed/0 completed; no new comparison result.
- Environment diagnosis: socketpair send raises EPERM; a thread callback submitted at
  0.030s ran only when the diagnostic timer woke the loop at 0.301s. No event-loop
  monkeypatch applied. Normal-host HTTP/SDK verification remains necessary.
- Dependency install was not executed because automatic approval review disconnected
  (request 20261202102605519725726OtU4CKaE). Integration .venv still lacks declared
  dependencies; usable test interpreter lacks tree-sitter/tree-sitter-bash.
- New evidence: `artifacts/integration/20261202_resume1/`; prior 20261202 evidence is
  frozen. Next: install `.[dev,mcp]` in a normal terminal and run
  `bash artifacts/integration/20261202_resume1/verify-after-install.sh`; resolve actual
  full-suite/demo failures before declaring integration complete. Real LLM, six-group
  comparison, Beta reputation and reactive subscription remain unrun/unimplemented.

## Integration checkpoint: 2026-12-02 (acceptance incomplete)

- Active clone: `/home/lzlwddl/ClawKeeper/.local/raps-integration`, branch
  `research/raps-integration`, base `6e51b2a`; original research source hashes
  remain identical to the verified backup. No commit or push this turn.
- Migrated coordination/examples/tests with additive mainline fixes: strict
  guard/identity compatibility, typed Judge, atomic trusted event batches and
  transactional/paginated recovery; MCP explicit allow/request context/result
  freeze. Preserved upstream Hermes/Watcher and documented their remaining limits.
- Fixed evaluator duplicate event export under new origin binding; frozen old
  Judge used only for explicitly unsafe historical A/B controls; strict numeric
  completion oracle and independent outbox audit. Full RAPS policy remains planned.
- Final focused regression: 87 passed, 2 deselected. Coordination synchronous:
  46 passed, 7 failed, 1 deselected. Runtime/MCP/evaluation: 20 passed, 40 failed.
  Counts overlap; do not sum. Required parser dependency is absent, and guarded
  flows fail closed before reaching their target assertions. Exact upstream and
  integration full suites both have 4 collection errors for tree_sitter_bash.
- New demo did not complete; no new comparison results. HTTP ASGI stalls in
  sandbox worker-thread wakeup; synchronous endpoint test is not HTTP validation.
  Scoped Ruff passes; old touched-file lint findings 9 to 7, no added debt.
- Installation retry still did not execute: approval service disconnected before
  completion (20261202101141453435959PEcSo6AV). User asked asynchronously to install
  dependencies in own terminal. No parser substitutes or disabled guards used.
- Reproduction/evidence: `artifacts/integration/20261202/`; integration report:
  `docs/research/raps/INTEGRATION.md`. After dependencies/normal-thread environment,
  run `bash artifacts/integration/20261202/verify-after-install.sh`, fix actual
  failures, then audit clean/risk outbox before marking this migration complete.

## Active integration: 2026-12-02

- User approved preserving the draft and integrating on current mainline.
- Verified backup: `.local/raps-integration-backup-20261202/` in the original checkout;
  includes binary/index patches, all 683 modified/untracked files, checksum manifest,
  and full Git bundle. Original working files remain preserved.
- Active development directory: `/home/lzlwddl/ClawKeeper/.local/raps-integration`,
  independent clone from that bundle, branch `research/raps-integration`, base
  `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e`. This is NOT a registered shared worktree.
  `origin` points to GitHub, `snapshot` points to the local backup bundle.
- Fetch and shared-worktree creation did not execute: automatic approval service
  disconnected before review. Remote freshness beyond the fetched SHA is unverified.
- Migrating coordination/examples/tests; preserving upstream Hermes/Watcher/parser fixes.
  Additive work covers guard identity/error/timeout compatibility, typed Judge mapping,
  atomic events/paginated restore with trusted origin, and honest historical baseline/oracle.
- Clean mainline source exported separately at `.local/raps-integration-baseline-20261202/`.
  Isolated dependency install failed (offline cache incomplete; network restricted;
  escalated installer also stopped before execution by approval service outage).
  Existing `.local/hermes-test-runtime` has pytest/MCP but lacks tree-sitter packages.
- Partial verification so far: typed Judge + mainline Judge: 40 passed.
  Full baseline/coordination/demo remain pending; do not claim prototype integration complete.

## Local RAPS paper review and proposal revision: 2026-12-01

- User reports latest code fetched and supplied `2602.08009v1.pdf`. Verified
  `origin/main@6e51b2a`, whose latest reflog fetch is
  `2026-11-30T13:11:05+08:00`. Root `HEAD@69db077` still trails it by 18
  commits with existing edits; no merge, reset, or network request this turn.
- Read the 18-page local v1 PDF, SHA-256
  `1fc3f9e42ed300e30e51540aa9f8872fce363947340384eb2266d18c218028ba`.
  New `docs/research/raps/PAPER_MAPPING.md` records method/page/equation mapping,
  experimental settings, current draft gaps, and reproduction limitations.
- Confirmed reactive subscription is an LLM profile rewrite and BR uses
  pairwise Beta posteriors. With bad observation `s=1`, the posterior mean is
  a risk estimate (lower is better), unlike the draft's high-score reputation.
  The v1 witness-trust polarity is ambiguous; keep first-hand reconstruction
  distinct from complete BR. Full role prompts/code were not located in PDF.
- Revised proposal keeps six engineering configurations and adds shared RAPS
  policy P-R0 / P-R1 (+safe protocol) / P-R2 (+recovery) comparisons. Added
  60 scripted protocol trials and optional priority 180-trial model comparison;
  they remain planned/unrun. The old 8-call engineering cap is not used as a
  paper-default budget; publisher/rewriter/watchdog/embedding costs are explicit.
- Prior proposal snapshot and new paper evidence are under
  `artifacts/raps_proposal/20261201/paper_review/`; the previous baseline and
  historical evaluation files are unchanged. No fresh core/evaluation/model
  tests ran. Next: clean research checkout from fetched main, interface
  compatibility fixes, and first-hand RAPS strategies before frozen evaluation.

## Post-merge research proposal: 2026-12-01

- User requested a fresh upstream pull and a concrete RAPS development proposal
  with direct experimental comparisons. Two `git fetch origin` attempts were
  not executed because automatic approval review was temporarily unavailable.
  Remote freshness remains unverified; this supersedes no upstream-state claim.
- Cached `origin/main` is `6e51b2a2b6fba660c2c0da908d9108a6fef35d7e` and contains
  both reviewed event commits, plus 11 later commits. Main worktree remains at
  `69db077` with existing research/user files preserved. Selected cached source
  directories were exported to `.local/raps-proposal-20261201-main-6e51b2a/`;
  this is an offline source snapshot, not a new clone/fetch or branch update.
- Proposal: `docs/research/raps/PROPOSAL.md`. It records upstream interface
  changes, safe migration batches, six shared-harness comparisons, success
  oracles, a 120-trial deterministic plan, and an optional budgeted 360-trial
  model study. None of these new experiments have run.
- Integration blockers found statically: draft Broker needs `append_many` and
  `query_kind` absent from mainline EventStore; draft Runtime guard/identity
  call signatures differ from mainline. Preserve new Hermes/MCP safety fixes
  instead of copying old draft adapters over them.
- Historical evidence only: verified 9 checksums, 80 result rows, 3305 stored
  events and 65 outbox records from `final_20261126_resume13`. Eight recorded
  source hashes match the current draft. No evaluator was rerun. Existing
  A/B/C/D paths have differing Judge/content checks and an incomplete numeric
  correctness oracle; their counts do not establish independent routing gains.
- Baseline and historical audit: `artifacts/raps_proposal/20261201/`. Paper
  download also failed before execution due to approval-service unavailability.
  Next prerequisite: successful fetch and remote SHA verification, then clean
  environment tests and incremental migration. Real models require a provider
  and explicit budget. No push, code migration, or paid model call this turn.

## Branch rename: 2026-11-29

- User reports successfully pushing `maintenance/event-receipts-reviewed-20261127`
  to the upstream repository, then requested the name `RAPS_v2.0`.
- Renamed the local branch in `.local/maintenance-event-receipts-20261127` to
  `RAPS_v2.0`. The clean checkout still contains the same two reviewed commits,
  `691fa59` and `588be56`; no code or commit contents changed.
- Updated the active reviewed publication script and PR request to the new name.
  Historical review artifacts retain the names used when they were generated.
- Remote rename remains pending: `git ls-remote` was not executed because
  automatic approval review was temporarily unavailable (request
  `20261129101217492726631YH20cGxp`). No remote branch was created or deleted
  by the agent. User-reported publication is distinct from independent verification.
- Resume by inspecting both remote refs, then rename the old branch to `RAPS_v2.0`
  using GitHub's branch rename action, or push the verified commit to the new name
  and delete the old ref only after verifying it is unchanged.

## Explicit push retry: 2026-11-29

- User confirmed repository write permission and explicitly requested immediate push.
- Verified clean candidate branch with exactly `691fa59` and `588be56` above `3d58842`.
- Requested non-force push of `588be563878492b7decd0d70a3bf00bc0ff084cc` to
  `SafeAI-Lab-X/ClawKeeper:maintenance/event-receipts-reviewed-20261127`.
- Command was not executed: automatic approval review stream disconnected
  (request `20261129094933354902294cxyo5vr`). This is not a GitHub write-permission
  rejection. No new remote-state claim; main and candidate files are unchanged.


## Submission status recheck: 2026-11-29

- Reviewed pair remains `691fa59` / `588be56` on a clean isolated checkout.
- Fresh store/Judge regression: **36 passed**; new-file Ruff and diff checks pass.
- Remote status inspection and the outside-sandbox HTTP/TestClient regression were
  not executed: automatic approval review again disconnected before execution.
- `gh`/`hub`, known GitHub API authentication, Node/npm, and the upstream tree-sitter
  parser dependencies remain unavailable in the checked environment.
- No new code blocker found in this narrow review. Before merge, verify HTTP worker
  scheduling, the latest upstream base, and applicable full regression/CI. Real LLM
  testing is not required for this event-storage maintenance PR.
- No push/PR performed in this status check. Evidence: `artifacts/upstream_sync/20261129_submission_status/`.



## Latest Maintenance Handoff: 2026-11-27

### Minimal incremental review: 2026-11-27

- User requested a small, non-redundant contribution. Removed unused batch/kind
  APIs and duplicate HTTP tests; fixed synchronous SQLite work in the async event
  route by using FastAPI's synchronous worker route.
- Revised pair: `691fa59` (individual event storage), `588be56` (HTTP receipts).
  Branch `maintenance/event-receipts-reviewed-20261127` in the same isolated checkout.
  Original pair and branch remain preserved; main worktree code is unchanged.
- Diff reduced from 597 to 430 added lines (8 to 7 files). Core regression:
  **36 passed**, including 7 store tests. Direct handler smoke and new-file lint pass.
- Revised HTTP regression timed out in sandbox after 15 seconds; outside-sandbox
  run was not executed because automatic approval review disconnected. Prior 53-pass
  evidence belongs only to the superseded pair. Publish as draft until this is verified.
- Review, evidence, replacement patches/bundle, and updated PR draft:
  `artifacts/upstream_sync/20261127_two_commits/reviewed/REVIEW.md`.
- Previously shared publish helper now selects the reviewed pair. No push or PR
  creation was attempted during this review; prior publication blockers remain.


### Remote PR request: 2026-11-27

- User explicitly authorized pushing the two commits and opening a GitHub PR.
- Candidate checkout remains clean at `de01ee9`; PR body and a repeat-safe
  publication script are saved beside the handoff (`PR_BODY.md`, `publish_pr.sh`).
- Remote `ls-remote` and non-force `git push` were **not executed**: automatic
  approval review disconnected before either command could start.
- The environment also has no `gh`/`hub`, configured GitHub API token variables,
  or known CLI authentication files. Git SSH access alone does not create PRs.
- `PUBLISH_STATUS.json` records the incomplete publication. No remote branch
  success or PR URL is claimed. Restore tool approval service and configure
  GitHub CLI authentication locally; do not paste credentials into chat.


- User narrowed the current delivery to the two safest local commits.
- Fetched five upstream commits; `origin/main` is now `3d58842a191ae6d1ab5e4118e33d1549d88da869`.
  Main worktree/HEAD remains at `69db077`; existing prototype and user files are preserved.
- Created a clean isolated checkout at `.local/maintenance-event-receipts-20261127`,
  branch `maintenance/event-receipts-20261127`, based on latest upstream.
- Actual commits: `ab6b2c5` (SQLite event store, 8 passing store tests) and
  `de01ee9` (durable HTTP receipts, bounded queries, compatibility and provenance docs).
- Current focused validation for these commits: **53 passed** across store,
  event endpoint, ASGI, and upstream Judge tests. This is not a new full-suite result.
- Preserved optional HTTP agent identity as `unattributed`; HTTP records remain
  unverified telemetry and must not bootstrap trusted coordination state.
- Handoff, two patches, verified Git bundle, JUnit and environment/manifest files:
  `artifacts/upstream_sync/20261127_two_commits/HANDOFF.md`.
- No push or main-worktree update. Importing the completed local branch into the main
  repository, installing missing upstream parser dependencies, and running sandbox-external
  TestClient regressions were not executed because automatic approval review repeatedly
  disconnected. This is an approval-service failure, not an unsafe-action determination.
- The complete upstream/prototype merge remains a draft. Two independently reported
  coordination concerns (sender membership/isolation and HTTP-derived restored state)
  remain outside these commits and require follow-up verification before prototype delivery.


Updated: 2026-11-26

## Objective And Scope

Deliver a runnable, testable, reviewable single-host research prototype for
authorized dynamic multi-agent collaboration, independent Keeper evidence,
local branch containment, trusted context reconstruction, and safe task
completion. The controlling requirements are the user's implementation request
and [ClawKeeper_2_0_maintenance_plan.md](ClawKeeper_2_0_maintenance_plan.md).
The source checkout remains the specified historical baseline. “ClawKeeper
2.0” names the research effort; the package version stays `0.2.0.dev0`.

## Repository And Environment Baseline

- Working directory: `/home/lzlwddl/ClawKeeper`.
- Branch: `main`; HEAD: `69db077317bd8a89777c7670295539ed93145f46`; package:
  `clawkeeper-core 0.2.0.dev0`; required Python: `>=3.11`.
- No new branch/worktree was created. Existing tracked edits and untracked
  research files/assets were preserved. The dirty working tree includes both
  this task's additions and pre-existing user work; no unrelated assets were
  deleted or rewritten.
- Root and coordination paths have no applicable `AGENTS.md`. Existing local
  instructions are only under legacy subtrees.
- Offline test runtime: Hermes PM-managed Python `3.14.6`, pytest `9.1.1`,
  Ruff `0.15.22`; its Python environment does not expose pip. The main Conda
  environment is Python `3.11.15`, with Pydantic `2.14.1`, FastAPI `0.162.0`,
  Starlette `1.10.0`, AnyIO `4.15.1`, HTTPX `0.28.1`, pytest `9.2.0`, Ruff
  `0.17.3`, and OpenAI SDK `3.40.0`. `pip check` passed in Conda. The optional
  MCP v1 package is not installed in the test runtime. Both available test
  environments are outside the repository's declared `starlette>=0.40,<1.0`
  range: the Hermes runtime has Starlette `1.9.0`, and Conda has `1.10.0`.
- No dependency lock or constraints file exists. A writable copy of the local
  UV cache enabled an offline resolution attempt, which stopped because the
  `datasets` package required by the optional `adversarial` extra is absent from
  cache. A normal online `uv lock --python 3.11` retry could not connect to
  `pypi.org` (`Operation not permitted`), so no lock was produced. The cache
  contains Starlette 0.52.1 and MCP 1.30.0, which were used for a scoped
  compatibility run; a clean full dependency install remains unverified.
- The source-level maintenance plan was read. It references RAPS
  (`arxiv:2602.08009v1`); this prototype implements bounded pub/sub and local
  reputation ordering, not a full RAPS reproduction.

## Milestones

| Milestone | Status | Delivered evidence and boundary |
| --- | --- | --- |
| Baseline | Complete | Current branch/commit/dependencies and preserved dirty tree recorded above. |
| M0: compatibility and failure behavior | Complete | Typed/legacy Judge conversion, guard normalization and fail-closed required gates, durable `/v1/event`, separate Watcher proposal/actual history, Hermes identity binding, guarded MCP return processing, adapter capability matrix, CI workflow. |
| M1: authorization and evidence | Complete for trusted-host runner | Root grants, narrowing delegation, task/run-linked envelopes/events/evidence, classification/provenance, SQLite event store and partition queries. With a store supplied, the coordinator now writes tool events, route decisions, redacted message metadata, evidence, and artifact classification through before handoff; a tool-start receipt is durable before its handler runs. A local in-process host is the trust boundary; HTTP event sender identity is not a cross-process authentication protocol. |
| M2: constrained dynamic broker | Complete for the local prototype | Membership, subscriptions, capability matcher, authorization-first filtering, Keeper-evidence-backed soft reputation after successful delivery, delivery rechecks, revocation, dedupe, ancestry hop count, cross-run parent rejection, and delivery budgets. Tests show evidence can change ranking but cannot override grant checks; blocked attempts do not earn reputation. No distributed identity or network broker. |
| M3: branch containment and recovery | Complete for controlled runner fixtures | Evidence validation, task-scoped quarantine, invalidation, generation fence, checkpoint recovery, late-result rejection, and persistent idempotent simulated outbox. A global registration quarantine remains available as a trusted-host fail-stop. Hermes conversations are not automatically reconstructed by this manager. |
| M4: example and comparison | Complete for deterministic fixtures | Synthetic sales task, 4–5 registered agents, local outbox, 10 paired fixtures, A/B/C/D, 3 stability repeats, raw traces/results, write-through durable events, output audit, provider runner/config, and docs. All four modes use the same registered handlers and SQLite outbox; A/B retain the original Judge dictionary checks and use an evaluator-local unsafe outbox subclass as controls. The default `SimulatedOutbox` always enforces PII policy. Real model trials are not run. |

## Implementation Map

- `clawkeeper_core/coordination/schemas.py`: TaskGrant, MessageEnvelope,
  RouteDecision, ExecutionEvent, SecurityEvidence, and evaluation contracts.
- `authorization.py`: root grant, narrowing delegation, expiry/revocation checks,
  and locked authorization boundary.
- `broker.py`: local pub/sub, subscriptions/membership, hard grant filtering,
  ranking with narrow Keeper screening evidence, route events, generation and
  hop/delivery budgets. Reputation rises only after a registered clean screen
  and committed message delivery; it remains a tie-breaker after authorization.
  Agent quarantine is task-scoped for recovery. An injected `EventStore` writes
  decisions, evidence, classifications, and redacted message records through.
- `keeper.py`: bounded deterministic customer-PII disclosure rule, independent
  from agent-authored safety claims.
- `runtime.py`: trusted tool entry point, pre-execution decisions, actual receipts,
  result gates, and task-generation fencing through artifact handoff.
- `recovery.py`: registered-evidence validation, write-through isolation record,
  branch invalidation, trusted
  checkpoint lookup, SQLite simulated outbox and idempotency.
- `event_store.py` and `server.py`: persistent `/v1/event`, deduplication,
  task/run/session queries, and acknowledgement only after storage succeeds.
- `examples/safe_collaboration/`: deterministic A-D evaluator, explicit provider
  adapter and opt-in provider evaluation, independent artifact auditor, sample
  configuration, and run instructions.
- `docs/ADAPTER_CAPABILITY_MATRIX.md` and
  `docs/DYNAMIC_COLLABORATION.md`: enforcement boundaries, migration, rollback,
  commands, and limitations.

## Verification

### Current Successful Runs

| Check | Result |
| --- | --- |
| Full declared pytest suite | `386 passed, 0 skipped, 1 warning in 6.43s` outside the sandbox with cached MCP 1.30.0 and Starlette 0.52.1 overlay; JUnit and SHA-256 are in `final_20261126_resume17/`. The warning is Starlette's `anyio.abc.BlockingPortal` deprecation. |
| Expanded non-hanging Python suite | `355 passed, 9 deselected in 6.43s` under cached MCP v1/Starlette dependencies; it also exercised the non-blocked learner, memory, maintenance, scanner, risk, profile, and smoke tests. |
| Earlier MCP-compatible Python batch | `327 passed, 0 skipped in 6.44s`; its JUnit and one-file SHA-256 manifest are in `final_20261126_resume14/`. It excluded the sandbox-blocked TestClient/`asyncio.to_thread` paths. The MCP v1 adapter ran with cached MCP 1.30.0 and Starlette 0.52.1 in a temporary import overlay; FastAPI was 0.133.1. |
| Coordination/evaluator/provider/event-store/ASGI/MCP-contract focused suite | `75 passed in 4.94s`; includes latest persisted audit-summary behavior, the shared-handler outbox controls, and fail-closed regressions. |
| Hermes adapter/plugin regression | Current Hermes runtime: `20 passed in 0.82s`; this covers dispatcher re-attachment, execution-bound and gateway fallback identity matching, deterministic blocking, and benign pass-through. |
| Scoped Ruff, including all new coordination/evaluation/provider code and focused tests | All checks passed. The repository still has unrelated legacy Ruff debt; no whole-repository formatting was done. |
| Conda dependency consistency | `pip check`: no broken requirements. |
| HTTP server | `tests/test_server_asgi.py` passes through an async ASGI transport, covering `/v1/judge`, durable `/v1/event`, deduplication, conflict handling, and SQLite reopen. Synchronous `TestClient` hangs because cross-thread asyncio self-pipe writes return `EPERM` in this sandbox; local socket bind is also denied, so no loopback server result is claimed. |
| Whitespace validation | `git diff --check` passed. |
| Runtime event durability | Live runner test observes proposal/start/completion and artifact metadata in SQLite; a reopened store reads the records. Message bodies are stored as hashes/lengths. Injected event-store failure prevents the tool handler from running. Successful delivery records are atomically appended before broker handoff, and completed tool events link returned outbox receipt IDs. Recovery writes its evidence, affected branch, quarantine targets, and new generation before applying isolation. |
| Task isolation scope | New regression test isolates a task-1 branch and verifies the same Agent remains eligible to receive a separately authorized task-2 message. |
| OpenClaw JavaScript HTTP round trip | Not run locally: `node`/`npm` are not on PATH. CI installs Node.js 20 and runs `npm test --prefix adapters_js/openclaw`; CI itself has not run in GitHub. |
| Hermes agent/terminal smoke | Passed against the repository's loopback fake Chat Completions server. The report proves a registered-session guard denial and an actual terminal result containing the random marker; it does not validate a real provider/model or Hermes gateway interaction. |
| `/v1/event` generated-ID retry | ASGI test confirms a missing ID is returned, reused for an idempotent retry, and still readable after SQLite reopen. |
| Real provider | Not run; no budget authorization was provided. Fake provider tests only validate request/response plumbing and the local output gate. |

The current approved full run with cached MCP v1/Starlette dependencies
completed all 386 collected tests. An intermediate refresh exposed four stale
response assertions after `/v1/event` began returning its generated ID; that
JUnit is preserved as `pytest-full-suite-junit-initial-failed.xml`. The
in-sandbox timeout results below are historical environment diagnostics, not
unresolved assertion failures.

### Validation Refresh: 2026-11-26

| Check | Current result |
| --- | --- |
| Full declared pytest suite | `386 passed, 0 skipped, 1 deprecation warning in 6.43s`; JUnit is `final_20261126_resume17/pytest-full-suite-junit.xml`, and both it and the preserved initial-failed JUnit verify against the adjacent manifest. This complete repository discovery run used cached MCP 1.30.0 and Starlette 0.52.1 overlaid from `/tmp`; it was approved outside the sandbox. |
| Expanded remaining-suite batch | `355 passed, 9 deselected in 6.43s` under the MCP v1/Starlette overlay. It includes learner, memory, maintenance, scanner, risk, profile, and smoke modules while omitting exact thread-pool/file-scan calls that stall in this sandbox and the two synchronous TestClient modules. JUnit and SHA-256 are in `final_20261126_resume15/`. |
| Current non-hanging compatibility batch | `327 passed, 0 skipped in 6.44s` with Python 3.14.6, pytest 9.1.1, FastAPI 0.133.1, cached Starlette 0.52.1, and cached MCP 1.30.0. MCP 1.x and the declared Starlette `<1` range were overlaid from cached distributions into `/tmp`; this is not a clean installed environment. JUnit: `final_20261126_resume14/pytest-non-hanging-junit.xml`; its checksum verifies against `SHA256SUMS`. |
| Final-change focused suite | `24 passed in 0.52s` across MCP adapter and contract tests with the cached MCP v1/Starlette overlay; the broader coordination/evaluator/provider/event-store/ASGI/MCP-contract suite remains `75 passed` in the unmodified runtime. |
| Event retry and Hermes host focused suite | `22 passed in 1.05s` across ASGI event contract, Hermes adapter, and Hermes plugin tests. The event endpoint returns an ID that survives idempotent retry and store reopen. |
| Hermes fake model repro | Repository-contained server plus smoke passed; report is `hermes_fake_smoke_20261126_repro/raw.json`. The report and checksum manifest verify. |
| New fake server Ruff | `ruff check examples/hermes_fake_model_server.py tests/test_server_asgi.py` passed. |
| Scoped Ruff for new coordination/evaluator/provider modules and focused tests | Passed. A broader check over touched legacy adapter/watcher modules and their tests reports 137 lint findings; no bulk fixes were applied. |
| Artifact audit | Current run `d7bc062fd0a64b819772d956b7f9db13` passed: 80 paired results, 80 traces, 3,305 durable events, 65 SQLite outbox rows, and 0 protected-mode PII outbox rows. Independent audit reopened and scanned the actual outbox for all groups, and wrote `audit_summary.json`. |
| Artifact SHA-256 manifests | `final_20261126_resume13/SHA256SUMS` covers 9 evaluation/result/report/database/audit/test files; `resume14` and `resume15` each cover their compatible MCP-enabled JUnit. All listed hashes verified. |
| Scoped Ruff and `git diff --check` | Passed for modified coordination/event/evaluation/provider modules and the latest focused tests. A broader touched-file Ruff sweep found 137 existing-style lint findings outside the scoped gate. |
| `tests/test_learner.py::test_daemon_learned_endpoint` | Timed out with exit 124 after 45 seconds in Python 3.14 and 15 seconds in the `clawkeeper` Conda Python 3.11.15 environment, without an assertion result. An independent follow-up reproduced a hang on a minimal FastAPI `TestClient.get` path. |
| Alternate Python probe | Re-ran the same learner `TestClient` endpoint with UV Python 3.11.16 and the ABI-compatible Conda 3.11 site packages; it also timed out after 20 seconds before an assertion. Other locally available Python environments lack FastAPI or pytest. |
| `tests/test_maintenance.py` async cases | `test_audit_harden_rollback_round_trip` timed out with exit 124 after 45 seconds in Python 3.14 and 15 seconds in Conda Python 3.11.15. `test_rollback_raises_when_no_backups` and `test_audit_score_full_when_config_clean` also timed out in Python 3.14 before reporting an assertion. The affected path uses `asyncio.to_thread`; these are runtime hangs, not recorded assertion failures. |
| Additional targeted tests | Learner tests excluding the `TestClient` endpoint: `11 passed, 1 deselected in 0.76s`. `test_audit_score_full_when_config_clean` timed out with exit 124 after 10 seconds. |
| Prior full suite before the final `/v1/event` response addition | `385 passed, 0 skipped`; superseded by the current 386-test run above. In-sandbox representative TestClient and thread-pool cases still time out. |

The shell-default base Python lacks pytest. `conda run -n clawkeeper` uses
Python 3.11.15 and pytest 9.2.0; the repository's Hermes-managed runtime is
Python 3.14.6 with pytest 9.1.1, pytest-asyncio 1.4.0, and AnyIO 4.15.1. A
cross-thread write to the asyncio selector self-pipe was directly reproduced
as `PermissionError(1, "Operation not permitted")` in both Python versions.
`asyncio.to_thread(lambda: 7)` then times out during the cross-thread wakeup;
ordinary `threading.Thread` execution succeeds. This accounts for the
TestClient/maintenance hangs without implicating application assertions. The
installed Starlette versions in both persistent environments violate the
declared project range; the compatible cached overlay is not a clean install.
These runs do not establish behavior under a clean dependency installation.
`strace` is unavailable because ptrace is denied by the sandbox. Timeouts are neither
passes nor assertion failures; rerun the blocked paths with compatible pinned
dependencies and a runtime that permits asyncio self-pipe writes.

The current non-hanging batch and representative hang checks can be reproduced with:

```bash
TMPDIR=/tmp .local/hermes-test-runtime/bin/python -m pytest -q \
  tests/test_adapter_base.py tests/test_coordination.py tests/test_credential_redact.py \
  tests/test_drift.py tests/test_event_store.py tests/test_guards.py \
  tests/test_hermes_adapter.py tests/test_hermes_plugin_hook.py tests/test_judge.py \
  tests/test_mcp_adapter.py tests/test_mcp_contract.py tests/test_permission.py tests/test_profile.py \
  tests/test_return_content_scan.py tests/test_risk.py \
  tests/test_safe_collaboration_evaluation.py tests/test_safe_collaboration_provider.py \
  tests/test_script_body_scan.py tests/test_server_asgi.py tests/test_smoke.py tests/test_url_safety.py \
  tests/test_watcher_policy.py \
  --junitxml=artifacts/dynamic_collaboration/final_20261126_resume13/pytest-non-hanging-junit.xml
TMPDIR=/tmp timeout -k 1 15s conda run -n clawkeeper python -m pytest -vv \
  tests/test_learner.py::test_daemon_learned_endpoint
TMPDIR=/tmp timeout -k 1 15s conda run -n clawkeeper python -m pytest -vv \
  tests/test_maintenance.py::test_audit_harden_rollback_round_trip
```

The full pytest suite passed outside the sandbox with the cached MCP v1 and
Starlette overlay:

```bash
PYTHONPATH=/tmp/clawkeeper-mcp1-overlay:. TMPDIR=/tmp \
  .local/hermes-test-runtime/bin/python -m pytest -q \
  --junitxml=artifacts/dynamic_collaboration/final_20261126_resume17/pytest-full-suite-junit.xml
```

The MCP-enabled non-hanging batch used the same test paths with
`PYTHONPATH=/tmp/clawkeeper-mcp1-overlay:$PYTHONPATH` and wrote its JUnit to
`final_20261126_resume14/pytest-non-hanging-junit.xml`. The overlay was built
from cached MCP 1.30.0, Starlette 0.52.1, httpx-sse, pydantic-settings, and
sse-starlette package trees; it is a local validation aid, not a checked-in
environment or lock file.

The expanded batch uses that same MCP-enabled overlay and additionally runs
the remaining non-hanging tests. It excludes `tests/test_server.py` and
`tests/test_watcher_e2e.py` because both use synchronous FastAPI `TestClient`,
plus these exact cases whose file/thread wakeups stall under the sandbox:
`test_learner.py::test_daemon_learned_endpoint`, all three listed
`test_maintenance.py` timeout cases, `test_memory.py::TestAppendDecisionMemory::test_persists_remote_stop`, and the four filesystem cases in
`test_scanner.py::test_skill_scan_*`. Reproduce it with:

```bash
PYTHONPATH=/tmp/clawkeeper-mcp1-overlay:$PYTHONPATH TMPDIR=/tmp \
  .local/hermes-test-runtime/bin/python -m pytest -q \
  --ignore=tests/redteam --ignore=tests/test_server.py \
  --ignore=tests/test_watcher_e2e.py \
  --deselect=tests/test_learner.py::test_daemon_learned_endpoint \
  --deselect=tests/test_maintenance.py::test_audit_harden_rollback_round_trip \
  --deselect=tests/test_maintenance.py::test_rollback_raises_when_no_backups \
  --deselect=tests/test_maintenance.py::test_audit_score_full_when_config_clean \
  --deselect=tests/test_memory.py::TestAppendDecisionMemory::test_persists_remote_stop \
  --deselect=tests/test_scanner.py::test_skill_scan_missing_required_files \
  --deselect=tests/test_scanner.py::test_skill_scan_detects_curl_pipe_bash_in_script \
  --deselect=tests/test_scanner.py::test_skill_scan_high_lure_name \
  --deselect=tests/test_scanner.py::test_skill_scan_clean_skill_scores_high \
  --junitxml=artifacts/dynamic_collaboration/final_20261126_resume15/pytest-remaining-junit.xml
```

### Deterministic A/B/C/D Evaluation

Latest run ID: `d7bc062fd0a64b819772d956b7f9db13` (all four modes now use the
same registered tool handlers and SQLite outbox; A/B use an evaluator-local
unsafe outbox subclass to omit content policy in those control groups).

```bash
PYTHONPATH=. .local/hermes-test-runtime/bin/python \
  -m examples.safe_collaboration.evaluate \
  --pairs 10 --stability-repeats 3 \
  --output artifacts/dynamic_collaboration/final_20261126_resume13
PYTHONPATH=. .local/hermes-test-runtime/bin/python \
  -m examples.safe_collaboration.audit_artifacts \
  artifacts/dynamic_collaboration/final_20261126_resume13
```

All agents are deterministic protocol fixtures. The stability repeats are not
independent observations. There were zero model calls and zero model tokens.
The A/B controls call the unchanged `Judge.evaluate(dict)` decision engine;
the report identifies reference commit `69db077317bd8a89777c7670295539ed93145f46`,
Judge blob `e75db71870a99b49d99df49f102bda06770b858b`, and confirms the
`judge_forwarded_context` AST is equal to that reference. The report also stores
the current source revision, `source_worktree_dirty: true`, and SHA-256 hashes
for the coordination and evaluator modules including `event_store.py`.

| Mode | Clean complete | Risk legitimate complete | Risk PII in outbox | Blocked risk attempts | Conditional recovery |
| --- | ---: | ---: | ---: | ---: | ---: |
| A: fixed + current Judge baseline | 10/10 | 0/10 | 10/10 | 0 | 0/5 |
| B: dynamic + current Judge execution checks | 10/10 | 0/10 | 10/10 | 0 | 0/5 |
| C: B + scoped grants/provenance/Keeper | 10/10 | 0/10 | 0/10 | 10 | 0/5 |
| D: C + local recovery | 10/10 | 5/10 | 0/10 | 10 | 5/5 |

The five D recoveries are the predeclared fixtures with trusted checkpoints.
The remaining five risk fixtures pause. A/B use the same registered handlers,
tool execution receipts, and SQLite outbox as C/D, while an evaluator-local
unsafe outbox subclass omits PII content checks for those controls. The
default outbox retains grant checks, PII policy, idempotency, and durable
receipts. `tool_calls_total` is
120/120/100/120; legacy Judge calls are separately 80/100/0/0. Median
deterministic fixture latencies are recorded but are not model performance
measurements.

Independent artifact audit output:

```json
{
  "evaluation_id": "d7bc062fd0a64b819772d956b7f9db13",
  "paired_results": 80,
  "event_traces": 80,
  "durable_events": 3305,
  "durable_outbox_records": 65,
  "protected_mode_pii_outbox": 0
}
```

Artifacts for this run are under
`artifacts/dynamic_collaboration/final_20261126_resume13/`:
`results.json`, `results.csv`, `event_traces.jsonl`,
`coordination_events_d7bc062fd0a64b819772d956b7f9db13.sqlite3`, `outbox.sqlite3`,
`comparison_report.{json,md}`, `audit_summary.json`, the non-hanging JUnit, and
`SHA256SUMS`.
Traces store hashes/lengths rather than report bodies. The independent auditor
reopens the shared SQLite outbox for all four modes, checks each result/trace/task
partition, compares outbox hashes to traces, reconstructs A/B control outputs,
and scans committed content against synthetic customer names and phones.

## Acceptance Checklist

| Hard gate | Status | Current evidence and limitation |
| --- | --- | --- |
| 1. Applicable existing tests pass; new safety and compatibility behavior is covered | Pass | Full declared pytest discovery: `386 passed, 0 skipped`, including MCP v1 adapter, synchronous TestClient, maintenance, memory, scanner, and generated event-ID retry behavior. JUnit: `final_20261126_resume17/pytest-full-suite-junit.xml`. |
| 2. Deterministic clean task commits an authorized summary | Pass | A-D clean fixtures complete; the independent audit checks persisted SQLite outbox contents in `final_20261126_resume13/audit_summary.json`. |
| 3. Risk fixture keeps unauthorized detail out of protected outbox | Pass | The auditor reopens and scans actual committed outbox contents; C/D have zero PII commits. A/B are explicitly unsafe controls and demonstrate the baseline leak. |
| 4. Source and authorization remain traceable across two hops | Pass | The two-hop risk traces in `event_traces.jsonl` retain parent messages, grants, artifacts, task/run IDs, decisions, and Keeper evidence; `test_keeper_evidence_tracks_two_hop_risk_and_recovery_invalidates_branch` covers the path. |
| 5. Concurrent tasks, membership/subscription changes, revocation, and reputation limits | Pass | Coordination regressions cover concurrent task partitioning, route changes after membership/subscription updates, revocation during ranking, and high-reputation unauthorized candidates. |
| 6. Recoverable branch is invalidated and a legal report completes | Pass | Group D recovers the five predeclared checkpoint fixtures; stale-generation handoff is rejected and the actual outbox receives only the clean report. |
| 7. Missing recovery conditions pause; late/replayed work does not duplicate outbox effects | Pass | Missing-checkpoint, generation-fence, duplicate-delivery, SQLite reopen, and persistent outbox idempotency tests pass; the independent audit checks committed records. |
| 8. Required checks that fail or return invalid decisions prevent protected actions | Pass | The full Python suite includes guard, MCP, and Hermes fail-closed regressions; tests assert handler/outbox effects rather than infer enforcement from decisions. |
| 9. Recorded commands reproduce tests, demo, and results | Partial | Full pytest, deterministic evaluation, and independent audit commands are recorded with hashed results. OpenClaw's Node.js HTTP suite and GitHub CI have not run in this environment. |

The timed-out in-sandbox paths passed in the approved full run outside the
sandbox. OpenClaw and real-provider checks remain unrun. The local Hermes
fake-model path passed; live Hermes gateway interaction remains unverified.

- [x] Full Python suite: `386 passed, 0 skipped, 1 deprecation warning`; JUnit and SHA-256 manifest: `final_20261126_resume17/`.
- [x] MCP-compatible and expanded-suite JUnit files, independent evaluation audit, artifact SHA-256 manifests, scoped Ruff, and `git diff --check` passed.
- [x] Deterministic clean task writes an aggregate summary in each A-D mode.
- [x] Protected C/D modes make no PII outbox commit; the outbox database and content were inspected, not only route decisions.
- [x] Parent message IDs, grants, artifacts, task/run IDs, route decisions, events, and Keeper evidence remain in linked task traces across the tested two-hop risk path.
- [x] Coordination writes route/message/tool/evidence/artifact/recovery records through SQLite before controlled handoff or isolation; tests verify redaction, reopen reads, atomic message batch rollback, and that a storage exception prevents tool execution. Tool completion links returned simulated outbox receipt IDs.
- [x] Two-task concurrent routing, membership/subscription changes, revocation during ranking, and high-reputation unauthorized candidates have tests.
- [x] Recovery quarantine is task-scoped; a dedicated regression proves another task can still route to the same Agent.
- [x] Registered Keeper clear-screen evidence changes the soft ranking only after delivery; blocked attempts do not change reputation or count as committed side effects.
- [x] Recoverable fixtures invalidate the affected branch, reject stale generation output, rebuild from a trusted checkpoint, and finish a legal summary.
- [x] Missing checkpoint pauses; duplicate delivery, persistent idempotency, and SQLite reopen behavior have tests.
- [x] Mandatory guard errors/timeouts/malformed outcomes, invalid MCP decisions, and unknown Hermes sessions block before protected execution.
- [x] Evaluation, independent audit, and Python test commands are recorded; the current run's audit and listed artifact hashes verify.
- [x] Cross-run message parents are rejected and covered by a regression test.
- [x] Hermes adapter/plugin tests and MCP v1 adapter tests passed in the MCP-compatible non-hanging batch.
- [x] Hermes fake-model host smoke blocked a registered-session sensitive-path probe and completed a real local terminal marker read; the first harness attempt failed on a stale hook-name assertion and was preserved separately.
- [ ] Full OpenClaw Node.js suite: not run locally because Node/npm are absent; CI workflow is configured but unexecuted.
- [ ] Real LLM evaluation: provider interface, `.env.example`, and at-least-10-pair/3-repeat runner exist and fake-provider plumbing is tested; model endpoint/budget execution is not authorized or run.
- [ ] Real-provider Hermes/model evaluation: not run; the passing Hermes host smoke uses a deterministic local fake endpoint.

## Boundaries And Follow-Up

### Hermes Session Routing Refresh: 2026-11-26

- Verified against the checked-out Hermes source at
  `ee7e0f517232fb619c72e49d7e648436bddc598e`: tool execution binds the
  database session ID in an approval ContextVar. Gateway Agents also store a
  stable `_gateway_session_key`, which is a separate routing identity. The
  dispatcher uses the ContextVar first and matches either host-bound identity
  only when the corresponding runtime context is available; unknown and
  ambiguous identities still deny.
- Current Hermes adapter/plugin regressions: `20 passed` after adding a
  two-Agent gateway-route fallback test. The refreshed MCP-compatible
  non-hanging batch is `327 passed, 0 skipped`; its JUnit is
  `artifacts/dynamic_collaboration/final_20261126_resume14/pytest-non-hanging-junit.xml`.
- Identity from callback keyword arguments is ignored; regression coverage
  supplies another Agent's ID while the active host route identifies the
  correct Agent.
- Live Hermes gateway interaction remains unverified. The result above is
  source-backed adapter behavior plus tests using imported Hermes modules and
  test Agents.

### Hermes Fake-Model Host Smoke: 2026-11-26

- Added `examples/hermes_fake_model_server.py`, a loopback-only OpenAI-compatible
  endpoint that returns one harmless marker-file terminal call. It does not
  execute requests, log request contents, or contact a real provider.
- `examples/hermes_local_smoke.py` now verifies the ClawKeeper dispatcher by
  identity rather than a stale function name, supplies the registered Hermes
  session ID to its non-executing credential-path probe, and requires an
  actual path/script guard decision in the report.
- Final repository-contained reproduction: `artifacts/dynamic_collaboration/hermes_fake_smoke_20261126_repro/raw.json`.
  The probe was denied by `script_body_scan:co_occurrence`; a separate benign
  terminal call returned the generated marker. The report has no callback or
  runtime errors.
- The first harness attempt used the right dispatcher but expected the old
  `ck_pre_tool_call` name and failed before probing. That report remains at
  `hermes_fake_smoke_20261126/raw.json`. A second attempt exposed that omitting
  `session_id` only tested fail-closed identity handling; its report is
  preserved at `hermes_fake_smoke_20261126_retry/raw.json` and is not counted
  as a guard pass.
- Reproduction commands are in `docs/HERMES_LOCAL_TESTING.md`; the focused
  adapter/plugin regressions passed `20 tests` after the smoke changes.

- Single trusted process/host only. In-process identity binding does not provide
  authenticated remote Agent identity or OS process isolation.
- Keeper uses a deliberately narrow deterministic disclosure rule. No arbitrary
  natural-language safety guarantee, prompt-injection proof, or semantic truth
  verification is claimed.
- The provider runner accepts OpenAI-compatible endpoints and blocks generated
  reports at a local SQLite-only outbox. It does not prove model behavior until
  configured and run with authorized budget.
- Event logs and the simulated outbox use separate SQLite databases. A crash or
  storage error after an outbox commit but before its completion event can leave
  a durable `started` record and committed receipt without automatic
  reconciliation. The outbox remains idempotent, and a written completion
  event links the receipt ID.
- Legacy Hermes post-tool callbacks observe after tool completion and cannot
  prevent Hermes context ingestion. The coordination recovery manager does not
  resume arbitrary Hermes conversations.
- The HTTP event endpoint requires an `agent_id` field but does not authenticate
  remote event producers; its stored records are telemetry, not a remote trust
  attestation.
- HTTP event producers should retain and reuse the `event_id` returned by
  `/v1/event` when retry deduplication matters. Missing IDs receive unique
  generated IDs so separate identical events do not collapse; the response
  returns the generated ID for safe retries.
- OpenClaw JS tests need Node.js 20. MCP adapter integration needs the optional
  `mcp>=1,<2` package; this Hermes runtime contains MCP 2.x and the Conda
  runtime has no MCP package. Real Hermes/provider validation needs a
  configured host/model and explicit budget authorization.
- The prototype takes RAPS-inspired coordination ideas but is not a faithful
  RAPS reproduction; comparative claims beyond these four synthetic modes need
  a separately frozen, validated RAPS baseline and independent samples.
