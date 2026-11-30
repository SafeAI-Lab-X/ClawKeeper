"""Protocol rejection, Hermes interception, and real process separation."""

# Numeric assertions and fixture-local imports keep scenario setup explicit.
# ruff: noqa: PLR2004, PLC0415

import inspect
import json
import select
import socket
import subprocess
import sys
import time
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest

from clawkeeper_core import learned_rules as rules
from clawkeeper_core.watcher.client import RuleSyncError, WatcherClient
from tests.watcher_process import fake_hermes_modules


def payload():
    return rules.make_snapshot([rules.validate_rule(r"CK_CANARY_\d+", "exec_gate")]).as_dict()


def response(data):
    return httpx.Response(200, json=data, headers={"ETag": f'"{data["version"]}"'})


def test_client_conditional_sync_and_single_authority():
    body = payload()
    requests = []

    def handler(request):
        requests.append(request)
        if len(requests) == 1:
            return response(body)
        return httpx.Response(
            304,
            headers={"ETag": f'"{body["version"]}"', "X-ClawKeeper-Instance": "restarted-server"},
        )

    with WatcherClient("http://watcher") as client:
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(handler))
        snapshot = client.sync_rules()
        assert client.sync_rules() is snapshot
        assert requests[1].headers["if-none-match"] == f'"{snapshot.version}"'
        assert client._server_instance == "restarted-server"
    with WatcherClient("http://different-watcher") as client:
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(lambda _: response(body)))
        with pytest.raises(RuleSyncError):
            client.sync_rules()
    assert rules.current_snapshot() is snapshot


@pytest.mark.parametrize(
    "failure",
    ["version", "target", "regex", "broad", "duplicate", "validator", "old_validator", "previous_validator", "disconnect", "bad304"],
)
def test_invalid_sync_preserves_previous_snapshot(failure):
    body = payload()
    calls = 0

    def handler(request):
        nonlocal calls
        calls += 1
        if calls == 1:
            return response(body)
        bad = json.loads(json.dumps(body))
        if failure == "disconnect":
            raise httpx.ConnectError("offline", request=request)
        if failure == "bad304":
            return httpx.Response(304, headers={"ETag": '"wrong"'})
        if failure == "version":
            bad["version"] = "wrong"
        elif failure == "target":
            bad["rules"][0]["guard_target"] = "unknown"
        elif failure in {"regex", "broad"}:
            bad["rules"][0]["pattern"] = "[" if failure == "regex" else ".*"
        elif failure == "duplicate":
            bad["rules"].append(bad["rules"][0])
        elif failure == "old_validator":
            bad["validation_version"] = 2
        elif failure == "previous_validator":
            bad["validation_version"] = 3
        else:
            bad["validation_version"] = 999
        return response(bad)

    with WatcherClient("http://watcher") as client:
        client._client.close()
        client._client = httpx.Client(transport=httpx.MockTransport(handler))
        previous = client.sync_rules()
        with pytest.raises(RuleSyncError):
            client.sync_rules()
        assert client._rules is previous and rules.current_snapshot() is previous


@pytest.mark.parametrize(
    "target,command",
    [
        ("exec_gate", "CK_CANARY_8421"),
        ("path_guard", "cat /tmp/CK_CANARY_8421"),
        ("script_body_scan", "CK_CANARY_8421"),
    ],
)
def test_hermes_interceptors_share_client_and_preserve_host_callbacks(monkeypatch, target, command):
    from clawkeeper_core.adapters.hermes import install
    from clawkeeper_core.judge import Judge

    terminal, computer, manager = fake_hermes_modules(
        lambda k, v: monkeypatch.setitem(sys.modules, k, v)
    )
    native_computer_approval = Mock(return_value="session")
    computer.set_approval_callback(native_computer_approval)
    client = Mock()
    snapshot = rules.make_snapshot([rules.validate_rule(r"CK_CANARY_\d+", target)])
    client.sync_rules.return_value = snapshot
    factory = Mock(return_value=client)
    monkeypatch.setattr("clawkeeper_core.watcher.client.WatcherClient", factory)
    agent = SimpleNamespace(
        session_id="s",
        conversation_history=[],
        tool_start_callback=None,
        tool_complete_callback=None,
    )
    install(Judge(), agent, watcher_url="http://watcher")
    hook = manager._hooks["pre_tool_call"][0]
    assert f"learned:{target}" in hook(tool_name="terminal", args={"command": command})["message"]
    assert terminal.callback(command) == "deny"
    assert computer._approval_callback(command) == "deny"
    native_computer_approval.assert_not_called()
    factory.assert_called_once()
    assert client.sync_rules.call_count == 3
    assert terminal.callback("ls -la") == "once"
    assert computer._approval_callback("ls -la") == "session"
    native_computer_approval.assert_called_once_with("ls -la", "")
    client.sync_rules.side_effect = RuleSyncError("offline")
    assert hook(tool_name="terminal", args={"command": "ls -la"})["action"] == "block"
    assert terminal.callback("ls -la") == "deny"
    assert agent._clawkeeper_decisions[-1]["source"] == "watcher:rule_sync"


def test_watcher_hook_preserves_signature_for_hermes_dispatch(monkeypatch):
    from clawkeeper_core.adapters.hermes import install

    terminal, _, manager = fake_hermes_modules(
        lambda name, module: monkeypatch.setitem(sys.modules, name, module)
    )
    agent = SimpleNamespace(session_id="s", tool_start_callback=None, tool_complete_callback=None)
    install(Mock(), agent)
    plain_hook, = manager._hooks["pre_tool_call"]
    plain_approval = terminal.callback

    client = Mock()
    client.sync_rules.return_value = rules.make_snapshot([])
    client.evaluate.return_value = {"decision": "allow"}
    monkeypatch.setattr("clawkeeper_core.watcher.client.WatcherClient", Mock(return_value=client))
    install(Mock(), agent, watcher_url="http://watcher")
    hook = manager._hooks["pre_tool_call"][-1]
    signature = inspect.signature(hook)
    assert signature == inspect.signature(plain_hook)
    assert inspect.signature(terminal.callback) == inspect.signature(plain_approval)

    # Hermes forwards additive metadata when the hook accepts extra keywords.
    args = {"command": "pwd"}
    payload = {"tool_name": "terminal", "args": args, "turn_id": "turn", "api_request_id": "req"}
    signature.bind(**payload)
    assert hook(**payload) is None
    client.evaluate.assert_called_once_with(session_id="s", tool_name="terminal", args=args, stated_intent=None)


def test_hermes_script_rule_failure_records_operator_decision(monkeypatch):
    from clawkeeper_core.adapters.hermes import install

    terminal, computer, _ = fake_hermes_modules(
        lambda name, module: monkeypatch.setitem(sys.modules, name, module)
    )
    computer.set_approval_callback(Mock(return_value="once"))
    rule = rules.validate_rule(r"CK_CANARY_\d+", "script_body_scan")
    client = Mock()
    client.sync_rules.return_value = rules.make_snapshot([rule])
    monkeypatch.setattr("clawkeeper_core.watcher.client.WatcherClient", Mock(return_value=client))
    monkeypatch.setattr(rules, "search_groups", Mock(side_effect=TimeoutError))
    agent = SimpleNamespace(session_id="s", tool_start_callback=None, tool_complete_callback=None)
    judge = Mock()
    install(judge, agent, watcher_url="http://watcher")

    for callback in (terminal.callback, computer._approval_callback):
        assert callback("pwd") == "deny"
        decision = agent._clawkeeper_decisions[-1]
        assert decision["source"] == "learned:script_body_scan:error"
        assert decision["evidence"]["decision"] == "ask"
    judge.evaluate.assert_not_called()


def test_hermes_guards_defer_calls_when_watcher_construction_fails(monkeypatch):
    from clawkeeper_core.adapters.hermes import install

    terminal, computer, manager = fake_hermes_modules(
        lambda name, module: monkeypatch.setitem(sys.modules, name, module)
    )
    computer.set_approval_callback(Mock(return_value="once"))
    factory = Mock(side_effect=RuntimeError("private connection details"))
    monkeypatch.setattr("clawkeeper_core.watcher.client.WatcherClient", factory)
    agent = SimpleNamespace(session_id="s", tool_start_callback=None, tool_complete_callback=None)
    judge = Mock()
    install(judge, agent, watcher_url="http://watcher")
    hook, = manager._hooks["pre_tool_call"]

    # Broadcasts for another session must be filtered before client construction.
    assert hook(session_id="other", tool_name="terminal", args={"command": "pwd"}) is None
    factory.assert_not_called()
    assert terminal.callback("pwd") == "deny"
    assert computer._approval_callback("pwd") == "deny"
    blocked = hook(tool_name="terminal", args={"command": "pwd"})
    assert blocked["action"] == "block" and "ask operator" in blocked["message"]
    assert [d["evidence"] for d in agent._clawkeeper_decisions] == [{"decision": "ask"}] * 3
    judge.evaluate.assert_not_called()

    # A later successful construction restores both paths without reinstalling Hermes.
    factory.side_effect = None
    client = factory.return_value
    client.sync_rules.return_value = rules.make_snapshot([])
    client.evaluate.return_value = {"decision": "allow"}
    judge.evaluate.return_value = {"decision": "continue"}
    assert hook(tool_name="terminal", args={"command": "pwd"}) is None
    assert terminal.callback("pwd") == "once"
    assert client.sync_rules.call_count == 2
    client.evaluate.assert_called_once()


def test_rules_endpoint_and_legacy_delete(isolated_learning):
    import hashlib

    from fastapi.testclient import TestClient

    from clawkeeper_core.watcher.daemon import build_app
    from tests.test_learned_rules import candidate

    assert isolated_learning.add(candidate())
    watcher = SimpleNamespace(
        model=SimpleNamespace(model_id="fake"), history=SimpleNamespace(_calls={})
    )
    with TestClient(build_app(watcher=watcher)) as client:
        first = client.get("/watcher/rules")
        data = first.json()
        assert len(data["rules"]) == 1 and "source_command" not in str(data)
        assert (
            client.get(
                "/watcher/rules", headers={"If-None-Match": first.headers["etag"]}
            ).status_code
            == 304
        )
        assert client.get("/watcher/health").json()["version"] == data["version"]
        legacy_hash = hashlib.sha256(candidate().pattern.encode()).hexdigest()
        assert client.delete(f"/watcher/learned/{legacy_hash}").json()["removed"]
        after = client.get("/watcher/rules")
        assert not after.json()["rules"] and after.headers["etag"] != first.headers["etag"]


def test_delete_retries_policy_reload_after_persisting_removal(isolated_learning, monkeypatch):
    from fastapi.testclient import TestClient

    from clawkeeper_core.watcher.daemon import build_app
    from clawkeeper_core.watcher.learner import StoreUnavailableError
    from tests.test_learned_rules import candidate

    assert isolated_learning.add(candidate())
    with TestClient(build_app(watcher=Mock())) as client:
        rule, = client.get("/watcher/rules").json()["rules"]
        url = f"/watcher/learned/{rule['id']}"
        with monkeypatch.context() as patch:
            patch.setattr(isolated_learning, "all", Mock(side_effect=StoreUnavailableError))
            first = client.delete(url)
            assert first.status_code == 503 and first.json()["detail"]["removed"] is True
            assert client.get("/watcher/rules").status_code == 503
            retry = client.delete(url)
            assert retry.status_code == 503 and retry.json()["detail"]["removed"] is False

        assert isolated_learning.all() == []
        retry = client.delete(url)
        assert retry.status_code == 200 and retry.json() == {"removed": False}
        active = client.get("/watcher/rules")
        assert active.status_code == 200 and active.json()["rules"] == []


def start_server(store_path, port=0):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen()
    port = listener.getsockname()[1]
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "tests.watcher_process",
            "server",
            str(store_path),
            str(listener.fileno()),
        ],
        pass_fds=(listener.fileno(),),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    listener.close()
    url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(proc.stderr.read())
        try:
            if httpx.get(url + "/watcher/health", timeout=0.3).status_code == 200:
                return proc, url, port
        except httpx.HTTPError:
            pass
        time.sleep(0.05)
    proc.kill()
    proc.wait(timeout=5)
    raise AssertionError("Watcher did not become ready")


def stop(proc):
    if proc is not None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream:
                stream.close()


def ask_adapter(proc, action, command="CK_CANARY_8421"):
    proc.stdin.write(json.dumps({"action": action, "command": command}) + "\n")
    proc.stdin.flush()
    ready, _, _ = select.select([proc.stdout], [], [], 15)
    assert ready, "Adapter did not respond"
    line = proc.stdout.readline()
    assert line, proc.stderr.read()
    return json.loads(line)


@pytest.mark.parametrize("legacy_record", [False, True])
@pytest.mark.parametrize("command", ["CK_CANARY_8421", "python -m CK_CANARY_8421", "CK_FIELD_8421", "python -m CK_FIELD_8421"])
def test_separate_process_learning_sync_restart_delete_and_disconnect(tmp_path, legacy_record, command):  # noqa: PLR0915 -- complete lifecycle across real processes
    server = adapter = None
    try:
        if legacy_record:
            from dataclasses import asdict

            from tests.test_learned_rules import candidate

            pattern = r"python\s+-m\s+CK_CANARY_\d+" if command.startswith("python") else r"CK_CANARY_\d+"
            record = asdict(candidate(pattern=pattern, command="", source_texts=["echo " + command]))
            record.pop("source_view_version")
            (tmp_path / "learned.json").write_text(json.dumps([record]))
        server, url, port = start_server(tmp_path / "learned.json")
        adapter = subprocess.Popen(
            [sys.executable, "-m", "tests.watcher_process", "adapter", url],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        with httpx.Client(base_url=url, timeout=3) as client:
            assert ask_adapter(adapter, "pre", "ls -la")["result"] is None
            empty_version = client.get("/watcher/rules").json()["version"]
            result = client.post(
                "/watcher/evaluate",
                json={
                    "session_id": "learn",
                    "tool_name": "terminal",
                    "args": {"command": command},
                },
            )
            assert result.status_code == 200 and result.json()["decision"] == "deny"
            assert result.json()["deterministic_findings"] == []
            snapshot = client.get("/watcher/rules").json()
            assert snapshot["pid"] == server.pid and snapshot["pid"] != adapter.pid
            assert snapshot["version"] != empty_version and len(snapshot["rules"]) == 1
            if "CK_FIELD" in command:
                assert snapshot["rules"][0]["subject"] == ("python.module" if command.startswith("python") else "program.name")
            synced = ask_adapter(adapter, "pre", command)
            assert "learned:exec_gate" in synced["result"]["message"]
            assert synced["version"] == snapshot["version"]
            assert ask_adapter(adapter, "approval", command)["result"] == "deny"
            assert not ask_adapter(adapter, "inspect", "echo " + command)["result"]["block"]
            old_instance = snapshot["instance_id"]
        stop(server)
        server, url, _ = start_server(tmp_path / "learned.json", port)
        with httpx.Client(base_url=url, timeout=3) as client:
            restored = client.get("/watcher/rules").json()
            assert restored["version"] == snapshot["version"]
            assert restored["instance_id"] != old_instance
            assert "learned:exec_gate" in ask_adapter(adapter, "pre", command)["result"]["message"]
            assert not ask_adapter(adapter, "inspect", "echo " + command)["result"]["block"]
            assert client.delete("/watcher/learned/" + snapshot["rules"][0]["id"]).json()["removed"]
            refreshed = ask_adapter(adapter, "pre", "ls -la")
            assert refreshed["version"] == empty_version and refreshed["result"] is None
            assert not ask_adapter(adapter, "inspect", command)["result"]["block"]
            # Restore a last-known rule, then disconnect. Failed synchronization
            # must retain that rule and stop an otherwise benign tool call.
            client.post(
                "/watcher/evaluate",
                json={
                    "session_id": "learn-again",
                    "tool_name": "terminal",
                    "args": {"command": command},
                },
            ).raise_for_status()
            assert "learned:exec_gate" in ask_adapter(adapter, "pre", command)["result"]["message"]
        stop(server)
        server = None
        assert ask_adapter(adapter, "pre", "ls -la")["result"]["action"] == "block"
        assert ask_adapter(adapter, "approval", "ls -la")["result"] == "deny"
        assert ask_adapter(adapter, "inspect", command)["result"]["block"]
    finally:
        stop(adapter)
        stop(server)
