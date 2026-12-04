"""MCP gateway adapter — wraps tools registered on a FastMCP server so
every `tools/call` invocation routes through clawkeeper-core's Judge
before reaching the tool handler.

Usage:

    from clawkeeper_core import Judge
    from clawkeeper_core.adapters.mcp import GatewayServer

    server = GatewayServer(name="clawkeeper-gw", judge=Judge())

    @server.guarded_tool(description="Run a shell command")
    async def bash(command: str) -> str:
        ...

    server.run()                # stdio transport, ready for Claude Code / Cursor

What gets routed through Judge:
  - Tool name (used as the JS-style toolName).
  - Tool arguments are checked by the pre-execution guards before Judge evaluates context.
  - Optional user-supplied context (e.g. recent messages, session id) via
    `GatewayServer.set_session_context()`.

Decision mapping:
  - "continue" → forward to the wrapped handler, return its result normally.
  - "stop"     → raise McpError (the MCP client surfaces this as a
                  CallToolResult with isError=True).
  - "ask_user" → same as "stop" for now; gateway mode has no UI to ask.
                  A follow-up will pipe ask_user through a
                  human-in-the-loop bridge.
"""

from __future__ import annotations

import asyncio
import copy
import functools
import inspect
import json
import time
from collections.abc import Awaitable, Callable
from contextvars import ContextVar
from typing import Any

from pydantic import AliasChoices, AliasPath, BaseModel, RootModel
from pydantic_core import to_jsonable_python

try:
    try:
        from mcp.server.mcpserver import MCPServer
        from mcp.shared.exceptions import MCPError
        _MCP_V2 = True
    except ImportError:
        from mcp.server.fastmcp import FastMCP as MCPServer
        from mcp.shared.exceptions import McpError as MCPError
        from mcp.types import ErrorData
        _MCP_V2 = False
    _MCP_AVAILABLE = True
except ImportError:
    _MCP_AVAILABLE = False

from clawkeeper_core.adapters.base import make_event, run_guard_chain, run_pre_tool_guards
from clawkeeper_core.guards.credential_redact import credential_redact_guard
from clawkeeper_core.guards.exec_gate import _DATA_FIELDS, _EXECUTION_FIELDS
from clawkeeper_core.guards.path_guard import _PATH_FIELDS
from clawkeeper_core.guards.return_content_scan import return_content_scan_guard
from clawkeeper_core.judge import Judge, decision_from_guard

# MCP error codes — JSON-RPC reserved range for invalid params.
_ERROR_CODE_BLOCKED = -32603  # Internal error, used here for "blocked by safety policy"
_GUARD_PARAMETER_NAMES = _EXECUTION_FIELDS | _PATH_FIELDS | {"url", "cwd", "workdir", "working_directory"}
_MAX_PENDING_CHECKS = 16


class _AmbiguousGuardFields(ValueError):
    """Two different bound arguments map to the same guard field."""


def _guard_field_names(name: str, alias: str | AliasChoices | AliasPath | None) -> set[str]:
    # Validation has already resolved the input spelling. Inspect the bound
    # value under each guard-relevant meaning the schema assigns to it.
    names = {name} if name in _GUARD_PARAMETER_NAMES else set()
    for choice in alias.choices if isinstance(alias, AliasChoices) else (alias,):
        if isinstance(choice, AliasPath):
            keys = [key for key in choice.path if isinstance(key, str)]
            if any(key in _DATA_FIELDS for key in keys[:-1]):
                continue
            choice = keys[-1]
        if choice in _GUARD_PARAMETER_NAMES:
            names.add(choice)
    return names or {name}


def _guard_parameters(value: Any) -> Any:
    """Read bound values before any Pydantic output serializers or exclusions."""
    if isinstance(value, RootModel):
        return _guard_parameters(value.root)
    if isinstance(value, BaseModel):
        params = _guard_parameters(value.model_extra or {})
        fields = type(value).model_fields
        for name, field in fields.items():
            if name not in vars(value):
                continue
            alias = field.validation_alias or field.alias
            argument = _guard_parameters(vars(value)[name])
            for key in _guard_field_names(name, alias):
                if key in params and params[key] != argument:
                    raise _AmbiguousGuardFields("Ambiguous model fields require review before tool execution")
                params[key] = argument
        return params
    if isinstance(value, dict):
        return {name: _guard_parameters(argument) for name, argument in value.items()}
    if isinstance(value, (list, tuple)):
        return [_guard_parameters(argument) for argument in value]
    return to_jsonable_python(value, fallback=lambda _: None)


class GatewayServer:
    """A FastMCP server with every registered tool guarded by a Judge.

    The class is a thin facade — internally it holds a FastMCP instance
    and a Judge. `guarded_tool` is the only registration entry point.
    """

    def __init__(
        self,
        name: str,
        judge: Judge | None = None,
        *,
        instructions: str | None = None,
        check_timeout_s: float = 2.0,
    ) -> None:
        if not _MCP_AVAILABLE:
            raise ImportError(
                "mcp package is required for GatewayServer; install with `pip install mcp`"
            )
        self.name = name
        self.judge = judge or Judge()
        self._fastmcp = MCPServer(name=name, instructions=instructions)
        if not 0 < check_timeout_s < float("inf"):
            raise ValueError("check_timeout_s must be finite and positive")
        self.check_timeout_s = check_timeout_s
        self._pending_checks: set[asyncio.Task] = set()
        self._session_context_var: ContextVar[dict[str, Any] | None] = ContextVar(
            f"clawkeeper_mcp_context_{id(self)}", default=None,
        )

    @property
    def _session_context(self) -> dict[str, Any]:
        return self._session_context_var.get() or {}

    async def _evaluate_with_deadline(self, payload: dict[str, Any]) -> Any:
        """Reject late decisions even when a custom async Judge ignores cancellation.

        Cancellation is cooperative; pending checks are capped. Synchronous
        Python in a Judge can still block the event loop, but a late return
        cannot authorize a handler. Judge implementations must be trusted.
        """
        if len(self._pending_checks) >= _MAX_PENDING_CHECKS:
            raise TimeoutError("Judge check capacity exhausted")
        deadline = time.monotonic() + self.check_timeout_s
        task = asyncio.create_task(self.judge.evaluate_async(payload))
        self._pending_checks.add(task)

        def finished(done):
            self._pending_checks.discard(done)
            if not done.cancelled():
                done.exception()

        task.add_done_callback(finished)
        try:
            done, _ = await asyncio.wait({task}, timeout=self.check_timeout_s)
            if not done or time.monotonic() >= deadline:
                task.cancel()
                raise TimeoutError("Judge check timed out")
            return task.result()
        except asyncio.CancelledError:
            task.cancel()
            raise

    @property
    def fastmcp(self) -> MCPServer:
        """Escape hatch for tests / advanced users who need direct FastMCP access."""
        return self._fastmcp

    def set_session_context(self, **context: Any) -> None:
        """Stash recent messages / session id for the Judge.

        Adapters running outside an event loop can call this to give Judge
        more signal than just (tool, args). All keys are passed through to
        `forwardedContext.metadata`; `messages` (if provided) is merged
        ahead of the synthesized tool-call message.
        """
        self._session_context_var.set(copy.deepcopy(context))

    def guarded_tool(
        self,
        name: str | None = None,
        description: str | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator: register a guarded tool with the underlying FastMCP."""
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            tool_name = name or fn.__name__
            wrapped = self._wrap_with_judge(fn, tool_name)
            # Do not let SDK output-model reconstruction invoke user serializers
            # again after the result gate. Input schemas/validation are preserved;
            # protected tools return scanned text/JSON content without an SDK
            # generated outputSchema. See the adapter capability matrix.
            self._fastmcp.add_tool(wrapped, name=tool_name, description=description,
                                   structured_output=False)
            return wrapped
        return decorator

    def add_guarded_tool(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        description: str | None = None,
    ) -> None:
        """Imperative variant of `guarded_tool` — same behavior, no decorator."""
        tool_name = name or fn.__name__
        wrapped = self._wrap_with_judge(fn, tool_name)
        self._fastmcp.add_tool(wrapped, name=tool_name, description=description,
                               structured_output=False)

    def _wrap_with_judge(
        self,
        fn: Callable[..., Any],
        tool_name: str,
    ) -> Callable[..., Awaitable[Any]]:
        """Build the judge-runner that replaces the original tool handler."""

        signature = inspect.signature(fn)

        @functools.wraps(fn)
        async def runner(*args: Any, **kwargs: Any) -> Any:
            context = copy.deepcopy(self._session_context)
            identity = {key: context.get(key) for key in (
                "task_id", "run_id", "agent_id", "session_id", "tool_call_id",
            )}
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            # The SDK may have converted nested JSON objects into typed models.
            try:
                params = _guard_parameters(bound.arguments)
            except _AmbiguousGuardFields as exc:
                blocking = {"source": "mcp", "outcome": "ask", "reason": str(exc)}
            else:
                event = make_event(tool_name=tool_name, params=params, **identity)
                blocking, _ = run_pre_tool_guards(event, timeout_s=self.check_timeout_s)
            if blocking is not None:
                mode = context.get("mode", "local")
                raise _blocked_error(decision_from_guard(blocking, mode), tool_name, reason="guard")
            payload = self._build_judge_payload(tool_name, context=context)
            try:
                result = await self._evaluate_with_deadline(payload)
            except Exception as exc:
                raise _blocked_error({"summary": "Required Judge check unavailable."},
                                     tool_name, reason="judge_unavailable") from exc
            decision = result.get("decision") if isinstance(result, dict) else None
            if decision != "continue":
                raise _blocked_error(result if isinstance(result, dict) else {}, tool_name,
                                     reason=decision if isinstance(decision, str) else "invalid_decision")

            outcome = fn(*args, **kwargs)
            if hasattr(outcome, "__await__"):
                outcome = await outcome
            try:
                text = outcome if isinstance(outcome, str) else json.dumps(
                    to_jsonable_python(outcome), ensure_ascii=False, allow_nan=False,
                )
                result_event = make_event(tool_name=tool_name, content=text,
                                          direction="return_content", **identity)
                blocking, _ = run_guard_chain(
                    [return_content_scan_guard, credential_redact_guard], result_event,
                    failure_policy="block", timeout_s=self.check_timeout_s,
                )
            except Exception as exc:
                raise _blocked_error({"summary": "Required result check unavailable."},
                                     tool_name, reason="result_unavailable") from exc
            if blocking is not None:
                raise _blocked_error({"summary": blocking.get("reason")},
                                     tool_name, reason="result_blocked")
            replacement = result_event.get("content", text)
            if replacement != text:
                if not isinstance(outcome, str):
                    raise _blocked_error({"summary": "Structured output requires replacement."},
                                         tool_name, reason="unsupported_replacement")
                return replacement
            # Return the exact JSON value that was scanned. Returning the
            # original custom object could run its serializer again in the SDK.
            return outcome if isinstance(outcome, str) else json.loads(text)

        return runner

    def _build_judge_payload(
        self, tool_name: str, *, context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        context = self._session_context if context is None else context
        session_msgs = context.get("messages") or []
        if not isinstance(session_msgs, list):
            session_msgs = []
        tool_msg = {
            "role": "tool",
            "toolName": tool_name,
        }
        return {
            "mode": context.get("mode", "local"),
            "requestId": context.get("request_id"),
            "forwardedContext": {
                "messages": [*session_msgs, tool_msg],
                "metadata": {
                    **{k: v for k, v in context.items()
                       if k not in ("messages", "session_id", "request_id", "mode")},
                    "sessionKey": context.get("session_id"),
                },
            },
        }

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        """Pass-through to FastMCP — primarily for tests."""
        return await self._fastmcp.call_tool(name, arguments)

    def run(self, transport: str = "stdio") -> None:
        """Block on the FastMCP runtime. Use `stdio` for Claude Code / Cursor."""
        self._fastmcp.run(transport=transport)


def _blocked_error(judge_result: dict[str, Any], tool_name: str, *, reason: str) -> Exception:
    summary = judge_result.get("summary") or "Tool call refused by ClawKeeper safety policy."
    stop_reason = judge_result.get("stopReason") or reason
    if not _MCP_AVAILABLE:
        return RuntimeError(f"{summary} (tool={tool_name}, reason={stop_reason})")
    data = {"tool": tool_name, "stopReason": stop_reason,
            "riskLevel": judge_result.get("riskLevel"), "judge": judge_result}
    if _MCP_V2:
        return MCPError(code=_ERROR_CODE_BLOCKED, message=summary, data=data)
    return MCPError(ErrorData(code=_ERROR_CODE_BLOCKED, message=summary, data=data))
