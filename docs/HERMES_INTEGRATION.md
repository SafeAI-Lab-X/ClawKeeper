# Integrating ClawKeeper with Hermes Agent

This is the v0.2.0 reference integration. Hermes is the first universal target
because (a) it's open source, (b) it's mostly Python, and (c) its callback API
maps cleanly onto ClawKeeper's `Decision` shape.

## Interception points Hermes exposes

| Hermes hook | Path | What it gives us | Used for |
| --- | --- | --- | --- |
| `set_approval_callback(cb)` | `hermes_agent/tools/terminal_tool.py:255` | Pre-execution gating for shell commands. Callback returns `"once" / "session" / "always" / "deny"`. **Blocks execution if it returns "deny".** | The judge's enforcement path |
| `set_approval_callback(cb)` | `hermes_agent/tools/computer_use/tool.py:60` | Same, for GUI/computer-use actions | The judge's enforcement path |
| `tool_start_callback` | `AIAgent.__init__` arg | Fires when a tool call begins | Profiler, drift, decision memory |
| `tool_complete_callback` | `AIAgent.__init__` arg | Fires after a tool call returns | Profiler, post-hoc risk scoring |
| `step_callback`, `thinking_callback`, `reasoning_callback` | `AIAgent.__init__` args | Trace of model reasoning | Intent extraction for drift detection |
| `stream_delta_callback` | `AIAgent.__init__` arg | Streaming tokens | Could feed early-warning input guards |

## Wiring (minimal example)

```python
from clawkeeper_core import Judge
from clawkeeper_core.adapters.hermes import install as install_clawkeeper
# Hermes Agent installs flat top-level modules (no `hermes_agent.` prefix):
from run_agent import AIAgent

judge = Judge()    # default policy; Judge(policy={...}) to customize

agent = AIAgent(
    model="anthropic/claude-opus-4-7",
    enabled_toolsets=["terminal", "files"],
    # … usual Hermes config (provider, API key env vars, etc.) …
)

install_clawkeeper(judge, agent)

# Off you go.
agent.run(user_prompt="Refactor the auth module.")
```

With `install_clawkeeper(judge, agent, watcher_url="http://127.0.0.1:9099")`,
the adapter captures the original `user_message` from Hermes's `pre_llm_call`
hook before tools run, and sends it as `stated_intent` with each Watcher
evaluation. It keeps user turns in chronological order per session, preserving
the original task and constraints alongside later revisions even if the
model-facing history is compressed or rewritten within the same session ID. The hook's model-facing
`conversation_history` is not used as a source of new user authorization.

For hosts that expose an agent-level `conversation_history`, its user messages
provide a fallback until input is captured from the turn hook, and seed earlier
context on the first captured turn. The host must preserve message roles so
that only actual user input is marked `user`. Assistant and tool messages are
excluded; multimodal messages contribute only their text blocks. With no user
text available, the adapter leaves `stated_intent` unset, preserving any intent
explicitly registered with the Watcher.

Process-global hooks ignore events carrying another session's ID. Reinstalling
for the same agent or replacing it with a new agent for the same session
replaces the previous ClawKeeper plugin hooks and retains captured user input,
so each proposed call is evaluated once. Hosts must provide distinct session
IDs for independent conversations. A tool call without a session ID uses the
sole registered session. With multiple sessions it is blocked once and the
operator is asked to retry with the session ID.

If Hermes rotates `session_id` during compression, the new ID is treated as a
separate Watcher session. Migrating user intent and tool history across session
IDs is outside this integration's current scope.

## Install footprint

Hermes' `pyproject.toml` exact-pins its core deps (including
`pydantic==2.12.5`), which conflicts with clawkeeper-core's looser
`pydantic>=2.6`. Two ways to handle this:

  - **Separate conda env (recommended)**: install hermes-agent into a
    dedicated env, then `pip install -e .` clawkeeper-core into the
    same env. Tested working with Python 3.11.
  - **Single env**: accept whichever pydantic version Hermes installs.
    clawkeeper-core works with 2.12.x and 2.13.x.

## What `install(judge, agent)` does

Three wires get connected on the agent:

  - `tools.terminal_tool.set_approval_callback(approval_cb)` —
    every dangerous bash/exec invocation goes through `approval_cb`,
    which builds a `JudgeContext`, calls `judge.evaluate`, and
    returns `"once" | "session" | "always" | "deny"`.
  - `tools.computer_use.tool.set_approval_callback(approval_cb)` —
    same callback wired into GUI/computer-use actions.
  - `agent.tool_start_callback` / `agent.tool_complete_callback` —
    observation hooks. The adapter wraps the existing callbacks
    (chains to them after emitting a `tool_start` / `tool_complete`
    `AgentEvent`). Attach `judge.profiler = AgentProfiler()` from
    `clawkeeper_core.profile` to collect these events. Only starts count as
    tool calls. The profiler groups sessions by `agent.agent_id` when
    available and falls back to `agent.session_id`. A profiler error is
    logged and the host callback still runs. Reinstalling on the same agent
    replaces its previous ClawKeeper observers and preserves the host callbacks.

`profiler.baseline(agent_id)` returns `None` until the first observation,
then a snapshot in the same format as `build_agent_profiles`. To check a
new activity before learning it, pass an event, a window of events, or a behavior summary to
`profiler.deviation(agent_id, recent)`. With no baseline the result has
`hasBaseline=False`. Each profiler instance accumulates its own in-memory
history. Its anomaly reports use `lookbackDays=None` for this observation period.
After a restart, replay saved events through `update()` to rebuild it.

## Mapping from JS-style judgement to Hermes return strings

```
judge.evaluate -> dict["decision"]    Hermes return string
─────────────────────────────────────────────────────────
"continue"                            "once"   (allow)
"stop"                                "deny"
"ask_user"                            "deny"   (cannot ask from inside an approval callback)
```

That's the entire user-facing API for the Hermes path. No fork. No
monkey-patching of Hermes internals.

## What happens at runtime

1. Hermes decides it wants to run `rm -rf /tmp/build`. Terminal tool sees this
   is a "dangerous" command and invokes our `approval_cb`.
2. The adapter builds a `JudgeContext`, calls `judge.evaluate(ctx)`, and gets
   back a `Decision(outcome=Outcome.DENY, scope=ONCE, risk=HIGH, reason=…)`.
3. The adapter translates that to `"deny"` per the mapping in
   `clawkeeper_core/adapters/hermes.py`. Hermes refuses to execute.
4. For *all* tool starts/completes (dangerous or not), Hermes also fires
   `tool_start_callback` / `tool_complete_callback`. Those go through to
   `AgentProfiler.update(...)` when a profiler is attached.

## Limits to keep in mind

- `set_approval_callback` only fires for commands Hermes has *already* flagged
  as dangerous. Anything Hermes considers "safe by default" is invisible to the
  approval path. The observation callbacks see everything though, so risky
  patterns the rule engine knows about but Hermes doesn't will still trigger
  the drift / fingerprint / profile detectors — they just can't *block*.
- If you need to gate a tool Hermes deems safe (e.g. a `Read` of a sensitive
  path), the right move is to wrap that tool in the MCP gateway adapter when
  that lands in v0.2.1.

## Comparison with the v0.1 OpenClaw plugin

| Concern | v0.1 (OpenClaw plugin) | v0.2 (Hermes adapter) |
| --- | --- | --- |
| How attached | Plugin manifest + `api.on("before_tool_call", …)` | Two Python calls (`install(...)` after `AIAgent(...)`) |
| Decision logic location | Same JS module as the hook | Out-of-process or in-process Python core |
| Switching agents | Requires OpenClaw | Works for any agent with a callback hook |
| Add a new framework | Rewrite the plugin in that framework's SDK | New ~200 LOC adapter file under `clawkeeper_core/adapters/` |
