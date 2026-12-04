from pathlib import Path

import pytest

from clawkeeper_core import Decision, Judge, JudgeContext, Message
from clawkeeper_core.schemas import Outcome, judge_context_to_legacy


def test_typed_context_preserves_current_mainline_policy():
    context = JudgeContext(tool_name="bash", tool_args={"command": "ls -la"})
    judge = Judge()
    legacy = judge.evaluate(judge_context_to_legacy(context))
    assert judge.evaluate(context) == legacy
    assert legacy["decision"] == "continue"
    assert judge.evaluate_typed(context).outcome is Outcome.ALLOW


def test_typed_history_and_host_identity_take_precedence():
    context = JudgeContext(
        tool_name="read", messages=[Message(role="tool", tool_name="needs_review")],
        agent_id="bound-agent", session_id="bound-session", workspace=Path("/trusted"),
        metadata={"agentId": "forged", "sessionKey": "forged", "workspace": "/other"},
    )
    payload = judge_context_to_legacy(context)
    metadata = payload["forwardedContext"]["metadata"]
    assert metadata == {"agentId": "bound-agent", "sessionKey": "bound-session", "workspace": "/trusted"}
    assert Judge(policy={"requireUserConfirmationFor": ["needs_review"]}).evaluate(context)["decision"] == "ask_user"


@pytest.mark.parametrize("decision", [None, "unknown", [], {}, True])
def test_typed_decision_rejects_unknown_result(decision):
    with pytest.raises(ValueError, match="unknown"):
        Decision.from_legacy({"decision": decision})


def test_typed_context_keeps_current_cancellation_behavior():
    context = JudgeContext(tool_name="read", messages=[Message(role="user", content="Please stop by the office.")])
    assert Judge().evaluate_typed(context).outcome is Outcome.ALLOW
    context.messages[0].content = "请立刻停止。"
    assert Judge().evaluate_typed(context).outcome is Outcome.DENY
