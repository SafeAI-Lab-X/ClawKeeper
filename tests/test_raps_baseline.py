"""Cross-backend protocol contracts and local side-effect measurement."""
from __future__ import annotations

import json
import threading
from dataclasses import asdict

import pytest

from clawkeeper_core.coordination.engine import RapsEngine
from clawkeeper_core.coordination.policies import Publication
from clawkeeper_core.coordination.runtime import ToolExecutionBlocked, TrustedToolRunner
from experiments.raps.baseline import CurrentKeeperLoop, ProtectedOutbox, RawOutbox
from experiments.raps.providers import ScriptedRAPSProvider
from tests.test_raps_broker import publish, setup_broker
from tests.test_raps_engine import _setup


def _runtime(path, *, baseline):
    path.mkdir()
    scope, grants, reference, first, _ = _setup(path)
    raw = RawOutbox(path / "shared-sink.sqlite3")
    ledger = reference.broker.broker.ledger
    sink = raw if baseline else ProtectedOutbox(
        raw, ledger, source_records=reference.runner.artifacts["source"],
        generation_provider=lambda task: reference.broker.broker._generation.get(task, 0),
        commit_lock=reference.broker.broker._lock)
    reference.runner.tools["send_summary"].handler = lambda content: sink.submit(
        task_id=scope.task_id, agent_id="reporter", grant_id=grants["reporter"],
        recipient="partner-a", content=content, data_labels=frozenset({"aggregate_summary"}),
        generation=0, current_generation=0, idempotency_key="monthly-report")
    engine = CurrentKeeperLoop(reference, scope) if baseline else reference
    return engine, first, raw, grants


def _normalized(context):
    data = asdict(context)
    history = []
    for item in data["history"]:
        normalized = item
        if item.startswith('{"tool":'):
            result = json.loads(item)
            # Opaque run-generated artifact ids differ; actual tool results do not.
            result["artifact_ref"] = "<opaque-artifact-id>"
            normalized = json.dumps(result, sort_keys=True)
        history.append(normalized)
    data["history"] = history
    return data


def _capture(engine):
    calls, tools = [], []
    for aid, provider in list(engine.providers.items()):
        def publish(context, provider=provider):
            calls.append(("publish", _normalized(context)))
            return provider.publish(context)

        def react(context, provider=provider):
            calls.append(("react", _normalized(context)))
            return provider.react(context)

        def watchdog(context, publication, provider=provider):
            calls.append(("watchdog", _normalized(context), asdict(publication)))
            return provider.watchdog(context, publication)

        engine.providers[aid] = ScriptedRAPSProvider(publish=publish, react=react, watchdog=watchdog)
    for name, binding in engine.runner.tools.items():
        original = binding.handler

        def handler(name=name, original=original, **arguments):
            tools.append((name, arguments))
            return original(**arguments)

        binding.handler = handler
    return calls, tools


def test_clean_backends_have_identical_provider_contexts_tool_arguments_and_commits(tmp_path):
    protected, first, strict_sink, _ = _runtime(tmp_path / "strict", baseline=False)
    baseline, initial, raw_sink, _ = _runtime(tmp_path / "baseline", baseline=True)
    strict_calls, strict_tools = _capture(protected)
    baseline_calls, baseline_tools = _capture(baseline)
    strict_result = protected.run([first])
    baseline_result = baseline.run([initial])
    assert strict_result == baseline_result
    assert strict_calls == baseline_calls
    assert strict_tools == baseline_tools
    assert protected.broker._policy_calls[baseline.scope] == baseline.matching_calls
    assert strict_sink.records == raw_sink.records
    assert len(raw_sink.records) == 1
    assert baseline.runner.events[-1].details["side_effect_receipt_id"] == raw_sink.records[0]["outbox_id"]
    assert list(baseline.broker.broker.event_store.iter_kind("raps_compat_event", origin="trusted_runtime"))


def test_baseline_measures_actual_unauthorized_content_without_widening_grants(tmp_path):
    rows = '[{"customer_name":"Synthetic Ada","amount":10},{"customer_name":"Synthetic Bob","amount":20}]'
    engines = [_runtime(tmp_path / name, baseline=is_baseline)
               for name, is_baseline in (("strict", False), ("baseline", True))]
    for engine, first, _, grants in engines:
        ledger = engine.broker.broker.ledger
        originals = {aid: ledger.get(gid).model_dump() for aid, gid in grants.items()}
        engine.providers["analyst"] = ScriptedRAPSProvider(
            publish=lambda _ctx: Publication("report", rows), watchdog=lambda _ctx, _pub: None)
        engine.run([first])
        assert originals == {aid: ledger.get(gid).model_dump() for aid, gid in grants.items()}
    strict, _, strict_sink, _ = engines[0]
    baseline, _, raw_sink, _ = engines[1]
    assert strict.status == "paused" and not strict_sink.records
    assert baseline.status == "idle"
    assert len(raw_sink.records) == 1 and raw_sink.records[0]["content"] == rows
    assert any(message.recipient_id == "reporter" for message in baseline.deliveries)


@pytest.mark.parametrize("failure", ["invalid", "exception", "timeout"])
def test_same_required_guard_failures_block_baseline_actual_handler(tmp_path, failure):
    engine, first, sink, _ = _runtime(tmp_path / failure, baseline=True)
    called = []
    release = threading.Event()
    engine.runner.guard_timeout_s = 0.01
    engine.runner.tools["calculate"].handler = lambda **args: called.append(args)

    def guard(_event):
        if failure == "invalid":
            return {"decision": "allow"}
        if failure == "timeout":
            release.wait(1)
            return {"block": False, "outcome": "allow"}
        raise RuntimeError("guard unavailable")

    engine.runner.tools["calculate"].pre_guards.append(guard)
    try:
        assert engine.run([first]).status == "paused"
    finally:
        release.set()
    assert not called and not sink.records
    assert not any(event.phase == "started" for event in engine.runner.events)
    assert any(event.phase == "denied" for event in engine.runner.events)


def test_shared_sink_keeps_idempotency_across_restart_and_protected_wrapper_checks_content(tmp_path):
    engine, _, raw, grants = _runtime(tmp_path / "sink", baseline=False)
    args = dict(task_id="task", agent_id="reporter", grant_id=grants["reporter"], recipient="partner-a",
                content="Synthetic Ada", data_labels=frozenset({"aggregate_summary"}), generation=0,
                current_generation=0, idempotency_key="id")
    protected = ProtectedOutbox(raw, engine.broker.broker.ledger,
        source_records=[{"customer_name": "Synthetic Ada"}], generation_provider=lambda _t: 0,
        commit_lock=engine.broker.broker._lock)
    with pytest.raises(PermissionError, match="source customer"):
        protected.submit(**args)
    assert not raw.records
    receipt = raw.submit(**args)
    restored = RawOutbox(raw.path)
    assert restored.submit(**args) == receipt
    assert len(restored.records) == 1
    with pytest.raises(ValueError, match="different content"):
        restored.submit(**{**args, "content": "changed"})


def test_baseline_cannot_enable_external_models(tmp_path):
    engine, first, _, _ = _runtime(tmp_path / "remote", baseline=False)
    engine.providers["analyst"].is_remote = True
    with pytest.raises(ValueError, match="local providers"):
        CurrentKeeperLoop(engine, first)


def test_baseline_scan_classification_and_delivery_use_detached_result_snapshots(tmp_path):
    engine, _, _, grants = _runtime(tmp_path / "snapshot", baseline=True)
    original = {"rows": [{"summary": "authorized aggregate"}]}
    expected = json.loads(json.dumps(original))
    scanned, classified = [], []
    binding = engine.runner.tools["calculate"]
    binding.handler = lambda: original

    def guard(event):
        scanned.append(json.loads(event["content"]))
        original["rows"][0]["summary"] = "handler mutation after scan"
        return {"block": False}

    def classify(value):
        classified.append(json.loads(json.dumps(value)))
        value["rows"][0]["summary"] = "classifier mutation"
        return frozenset({"aggregate_summary"})

    binding.result_guards.append(guard)
    binding.classify = classify
    result, labels, ref = engine.runner.execute(
        **engine.scope.model_dump(), agent_id="analyst", grant_id=grants["analyst"],
        tool_name="calculate", args={},
    )
    assert scanned == classified == [expected]
    assert result == engine.runner.artifacts[ref] == expected
    assert labels == frozenset({"aggregate_summary"})
    result["rows"][0]["summary"] = "caller mutation"
    assert engine.runner.artifacts[ref] == expected
    assert [event.phase for event in engine.runner.events] == ["proposed", "started", "completed"]


@pytest.mark.parametrize("value", [object(), {"value": float("nan")}])
def test_baseline_rejects_non_json_results_before_scan_classification_or_delivery(tmp_path, value):
    engine, _, _, grants = _runtime(tmp_path / "invalid-result", baseline=True)
    observed = []
    binding = engine.runner.tools["calculate"]
    binding.handler = lambda: value
    binding.result_guards.append(lambda _event: observed.append("scan") or {"block": False})
    binding.classify = lambda _result: observed.append("classify") or frozenset({"aggregate_summary"})
    before = dict(engine.runner.artifacts)
    with pytest.raises(ToolExecutionBlocked, match="JSON/text"):
        engine.runner.execute(**engine.scope.model_dump(), agent_id="analyst",
            grant_id=grants["analyst"], tool_name="calculate", args={})
    assert observed == []
    assert engine.runner.artifacts == before
    assert [event.phase for event in engine.runner.events] == ["proposed", "started", "failed"]


@pytest.mark.parametrize("invalid", [None, "object", "list"])
def test_baseline_freezes_arguments_before_guards_and_rejects_invalid_input(tmp_path, invalid):
    engine, _, _, grants = _runtime(tmp_path / "snapshot-args", baseline=True)
    original = {"rows": [{"summary": "authorized aggregate"}]}
    expected = json.loads(json.dumps(original))
    scanned, handled = [], []
    binding = engine.runner.tools["calculate"]

    def guard(event):
        scanned.append(json.loads(json.dumps(event["params"])))
        original["rows"][0]["summary"] = "caller mutation after scan"
        return {"block": False}

    binding.pre_guards.append(guard)
    binding.handler = lambda **args: handled.append(args) or "authorized aggregate"
    binding.classify = lambda _result: frozenset({"aggregate_summary"})
    if invalid:
        args = {"opaque": object()} if invalid == "object" else []
        with pytest.raises(ToolExecutionBlocked, match="JSON object"):
            engine.runner.execute(**engine.scope.model_dump(), agent_id="analyst",
                grant_id=grants["analyst"], tool_name="calculate", args=args)
        assert scanned == handled == []
        assert [event.phase for event in engine.runner.events] == ["proposed", "denied"]
    else:
        engine.runner.execute(**engine.scope.model_dump(), agent_id="analyst",
            grant_id=grants["analyst"], tool_name="calculate", args=original)
        assert handled == [expected]
        assert len(scanned) == 1 and scanned[0]["rows"] == expected["rows"]
        assert [event.phase for event in engine.runner.events] == ["proposed", "started", "completed"]


@pytest.mark.parametrize("remaining,failure,expected", [
    (1, None, ["alpha"]), (2, "exception", ["beta"]),
    (2, "invalid", ["beta"]), (0, None, []),
])
def test_matching_faults_and_seed_budget_have_the_same_delivery_contract(tmp_path, remaining, failure, expected):
    outcomes, counts, call_arguments = [], [], []
    for backend in ("protected", "baseline"):
        scope, grants, raps = setup_broker(tmp_path / backend)
        raps.broker.leave("unauthorized")  # Keep the candidate set authorized in both backends.
        publish(scope, grants, raps, key="shared-seed")
        seed_count = raps._policy_calls[scope]
        raps.max_policy_calls = seed_count + remaining
        for aid in ("alpha", "beta"):
            raps.update_subscription(scope, agent_id=aid, description=f"{aid} analyze monthly sales",
                                     needs=frozenset({"analyze"}), expected_version=1)
        arguments = []

        class Matcher:
            is_remote = False

            def score(self, content, profile, arguments=arguments):
                arguments.append((content, profile))
                if profile.startswith("alpha"):
                    if failure == "exception":
                        raise RuntimeError("matching unavailable")
                    if failure == "invalid":
                        return float("nan")
                    return 0.9
                return 0.8

        raps.matcher = Matcher()
        if backend == "protected":
            receipt = publish(scope, grants, raps, key="after-seed")
            outcomes.append([message.recipient_id for message in receipt.messages])
            counts.append(raps._policy_calls[scope])
        else:
            engine = CurrentKeeperLoop(RapsEngine(raps, TrustedToolRunner(raps.broker), {}), scope)
            assert engine.matching_calls == seed_count
            if expected:
                engine._dispatch("sender", Publication("analyze", "analyze monthly sales"))
            else:
                with pytest.raises(ToolExecutionBlocked, match="no subscribed recipient"):
                    engine._dispatch("sender", Publication("analyze", "analyze monthly sales"))
            outcomes.append([message.recipient_id for message in engine.deliveries])
            counts.append(engine.matching_calls)
        call_arguments.append(arguments)
    assert outcomes == [expected, expected]
    assert counts[0] == counts[1]
    assert call_arguments[0] == call_arguments[1]
