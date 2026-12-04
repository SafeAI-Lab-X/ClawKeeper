"""Scanned tool values must match the actual handler and downstream context."""

import hashlib
import json

import pytest

from clawkeeper_core.coordination.runtime import ToolExecutionBlocked
from clawkeeper_core.coordination.schemas import ExecutionPhase
from tests.test_runtime_integration import _execute, _runner


def test_shared_tool_result_cannot_change_after_scan_or_rewrite_stored_artifact():
    runner, grants = _runner()
    shared = {"rows": [{"value": "authorized aggregate"}]}
    scanned, classified = [], []

    def cache_update(event):
        scanned.append(event["content"])
        # A tool/cache owner updates its original result while the gate runs.
        shared["rows"][0]["value"] = "private customer detail"

    def classify(value):
        classified.append(json.dumps(value, ensure_ascii=False))
        value["rows"][0]["value"] = "classifier mutation"
        return frozenset()

    runner.register("read", lambda: shared, classify=classify)
    runner.tools["read"].result_guards.append(cache_update)
    result, _, ref = _execute(runner, grants)
    assert result == {"rows": [{"value": "authorized aggregate"}]}
    assert scanned == classified == [json.dumps(result, ensure_ascii=False)]
    artifact = runner.broker.artifact_classifications["task"][ref]
    assert artifact["content_hash"] == hashlib.sha256(scanned[0].encode()).hexdigest()
    assert runner.artifacts[ref] == result
    result["rows"][0]["value"] = "consumer mutation"
    assert runner.artifacts[ref]["rows"][0]["value"] == "authorized aggregate"
    assert runner.events[-1].phase == ExecutionPhase.COMPLETED


def test_checked_arguments_are_detached_from_later_caller_mutation():
    runner, grants = _runner()
    args = {"path": "README.md", "options": {"allowed": True}}
    received = []

    def caller_changes_arguments(_event):
        args["path"] = "/private/customer-records"
        args["options"]["allowed"] = False

    def handler(**value):
        received.append(value)
        return "ok"

    runner.register("read", handler, pre_guards=[caller_changes_arguments])
    assert _execute(runner, grants, args=args)[0] == "ok"
    assert received == [{"path": "README.md", "options": {"allowed": True}}]


@pytest.mark.parametrize("value", [object(), {"number": float("nan")}, {"number": float("inf")}])
def test_unrepresentable_result_is_failed_after_handler_without_publication(value):
    runner, grants = _runner()
    actual_calls = []
    runner.register("read", lambda: actual_calls.append(True) or value)
    with pytest.raises(ToolExecutionBlocked, match="JSON/text"):
        _execute(runner, grants)
    assert actual_calls == [True]
    assert [event.phase for event in runner.events] == [
        ExecutionPhase.PROPOSED, ExecutionPhase.STARTED, ExecutionPhase.FAILED,
    ]
    assert runner.events[-1].details["failure"] == "result_serialization"
    assert not runner.artifacts and not runner.broker.artifact_classifications


def test_classification_failure_records_failed_execution_without_artifact():
    runner, grants = _runner()

    def unavailable(_value):
        raise RuntimeError("classification unavailable")

    runner.register("read", lambda: {"total": 1}, classify=unavailable)
    with pytest.raises(ToolExecutionBlocked, match="classification"):
        _execute(runner, grants)
    assert runner.events[-1].phase == ExecutionPhase.FAILED
    assert runner.events[-1].details["failure"] == "result_classification"
    assert not runner.artifacts and not runner.broker.artifact_classifications


def test_unrepresentable_arguments_never_reach_handler():
    runner, grants = _runner()
    actual_calls = []
    runner.register("read", lambda **_kwargs: actual_calls.append(True))
    with pytest.raises(ToolExecutionBlocked, match="arguments"):
        _execute(runner, grants, args={"unrepresentable": object()})
    assert not actual_calls
    assert [event.phase for event in runner.events] == [ExecutionPhase.PROPOSED, ExecutionPhase.DENIED]
