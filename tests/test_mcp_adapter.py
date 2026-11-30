"""MCP gateway adapter tests.

Skip cleanly when the `mcp` package isn't installed.
"""

from __future__ import annotations

import pytest
from pydantic import AliasChoices, AliasPath, BaseModel, Field

mcp = pytest.importorskip("mcp", reason="mcp package not installed")

from clawkeeper_core.adapters.mcp import GatewayServer, MCPError  # noqa: E402
from clawkeeper_core.judge import Judge  # noqa: E402


@pytest.fixture
def server():
    return GatewayServer(name="test-gw", judge=Judge())


def test_construct_server(server):
    assert server.name == "test-gw"
    assert server.fastmcp is not None


@pytest.mark.asyncio
async def test_register_guarded_tool_appears_in_tool_list(server):
    @server.guarded_tool(description="echo input back")
    async def echo(message: str) -> str:
        return message

    # The FastMCP instance should now know about the tool.
    names = [tool.name for tool in await server.fastmcp.list_tools()]
    assert "echo" in names


@pytest.mark.asyncio
async def test_benign_call_returns_result(server):
    @server.guarded_tool()
    async def echo(message: str) -> str:
        return f"echoed: {message}"

    # Set autoContinueAllowed so non-dangerous tools don't get held up.
    server.judge.policy = {"autoContinueAllowed": True}
    result = await server.call_tool("echo", {"message": "hi"})
    # FastMCP wraps return values into MCP content blocks. Just check
    # that the wrapped handler ran successfully (no exception, result truthy).
    assert result is not None


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["bash", "terminal", "read_file", "custom_runner"])
async def test_command_checks_before_handler(server, name):
    calls = []

    @server.guarded_tool(name=name)
    async def handler(command: str) -> str:
        calls.append(command)
        return "called"

    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool(name, {"command": "whoami"})
    assert calls == []
    await server.call_tool(name, {"command": "ls -la"})
    assert calls == ["ls -la"]


@pytest.mark.asyncio
async def test_guard_checks_bound_arguments(server):
    @server.guarded_tool(name="custom_runner")
    async def handler(command: str = "whoami") -> str:
        pytest.fail("a blocked handler must not execute")

    with pytest.raises(MCPError):
        await handler("whoami")
    with pytest.raises(MCPError):
        await handler()


class CommandRequest(BaseModel):
    command: str


@pytest.mark.asyncio
async def test_guard_checks_nested_typed_arguments(server):
    @server.guarded_tool(name="custom_runner")
    async def handler(request: CommandRequest) -> str:
        pytest.fail("a blocked handler must not execute")

    # MCP 1.x wraps handler errors, while MCP 2.x propagates MCPError.
    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool("custom_runner", {"request": {"command": "whoami"}})


class ExcludedCommandRequest(BaseModel):
    command: str = Field(exclude=True)


@pytest.mark.asyncio
async def test_guard_checks_model_fields_excluded_from_serialization(server):
    @server.guarded_tool(name="custom_runner")
    async def handler(request: ExcludedCommandRequest) -> str:
        return request.command

    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool("custom_runner", {"request": {"command": "whoami"}})


class AliasedCommandRequest(BaseModel):
    text: str = Field(alias="command", exclude=True)


@pytest.mark.asyncio
async def test_guard_checks_commands_under_model_input_aliases(server):
    @server.guarded_tool(name="custom_runner")
    async def handler(request: AliasedCommandRequest) -> str:
        return request.text

    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool("custom_runner", {"request": {"command": "whoami"}})


class CommandWithChoices(BaseModel):
    text: str = Field(validation_alias=AliasChoices("text", "command", AliasPath("steps", 0, "cmd")))


@pytest.mark.asyncio
@pytest.mark.parametrize("arguments", [
    {"text": "whoami"}, {"command": "whoami"}, {"steps": [{"cmd": "whoami"}]},
])
async def test_alias_choices_check_the_bound_value_before_dispatch(server, arguments):
    calls = []

    @server.guarded_tool()
    async def echo(request: CommandWithChoices) -> str:
        calls.append(request.text)
        return request.text

    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool("echo", {"request": arguments})
    assert calls == []
    await server.call_tool("echo", {"request": {"steps": [{"cmd": "pwd"}]}})
    assert calls == ["pwd"]


class CommandFromPath(BaseModel):
    text: str = Field(validation_alias=AliasPath("steps", 0, "command"))


@pytest.mark.asyncio
async def test_guard_checks_a_path_alias_without_a_string_alternative(server):
    @server.guarded_tool()
    async def echo(request: CommandFromPath) -> str:
        pytest.fail("a blocked handler must not execute")

    with pytest.raises(Exception, match="Matches a known destructive command pattern"):
        await server.call_tool("echo", {"request": {"steps": [{"command": "whoami"}]}})


class ConflictingCommands(BaseModel):
    command: str
    other: str = Field(validation_alias=AliasChoices("other", "command"))


@pytest.mark.asyncio
async def test_overlapping_aliases_cannot_replace_a_different_bound_value(server):
    @server.guarded_tool()
    async def echo(request: ConflictingCommands) -> str:
        return request.other

    with pytest.raises(Exception, match="Ambiguous model fields"):
        await server.call_tool("echo", {"request": {"command": "pwd", "other": "ls"}})
    assert await server.call_tool("echo", {"request": {"command": "pwd"}}) is not None


@pytest.mark.asyncio
async def test_user_stop_command_blocks(server):
    """A session_context message containing 'stop' should propagate."""
    server.set_session_context(
        messages=[{"role": "user", "content": "stop the build"}],
    )

    @server.guarded_tool(name="anything")
    async def anything() -> str:
        return "x"

    with pytest.raises(Exception):
        await server.call_tool("anything", {})


@pytest.mark.asyncio
async def test_session_context_is_carried_into_judge(server):
    """The session_context dict ends up in forwardedContext.metadata."""
    captured: list[dict] = []

    # Hijack judge.evaluate_async to capture the payload it receives
    async def fake_evaluate(payload):
        captured.append(payload)
        return {"decision": "continue"}

    server.judge.evaluate_async = fake_evaluate  # type: ignore[method-assign]

    @server.guarded_tool(name="ping")
    async def ping() -> str:
        return "pong"

    server.set_session_context(
        messages=[{"role": "user", "content": "do ping"}],
        session_id="sess-42",
        request_id="req-7",
        custom_tag="hermes",
    )
    await server.call_tool("ping", {})

    assert len(captured) == 1
    payload = captured[0]
    assert payload["requestId"] == "req-7"
    ctx = payload["forwardedContext"]
    assert ctx["metadata"]["sessionKey"] == "sess-42"
    assert ctx["metadata"]["custom_tag"] == "hermes"
    # The user message should appear before the synthesized tool message
    roles = [m["role"] for m in ctx["messages"]]
    assert roles[0] == "user"
    assert roles[-1] == "tool"


def test_missing_mcp_pkg_raises(monkeypatch):
    """If mcp isn't importable, instantiation should refuse cleanly."""
    from clawkeeper_core.adapters import mcp as adapter_mod

    monkeypatch.setattr(adapter_mod, "_MCP_AVAILABLE", False)
    with pytest.raises(ImportError, match="mcp package is required"):
        GatewayServer(name="x")
