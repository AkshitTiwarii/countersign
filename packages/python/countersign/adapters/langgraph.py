"""Countersign for LangChain tools and LangGraph (``pip install countersign[langgraph]``).

``protect_tool(session, tool)`` wraps a LangChain ``BaseTool`` (including ``@tool`` functions) or any
duck-typed object with ``name`` and ``invoke``/``ainvoke`` (or a plain function). The result is a
LangChain ``StructuredTool`` with the same name, description and args schema when ``langchain-core``
is installed and the input is a real ``BaseTool``; otherwise a small :class:`GuardedTool` with the
same ``invoke``/``ainvoke`` surface. Use it in ``ToolNode([...])`` or ``create_react_agent(tools=[...])``.

Human approval with ``interrupt()``: pass ``interrupt_on_approval=True`` (or use
:func:`guard_with_interrupt`). When Countersign holds a call for a person, the graph pauses with
``interrupt({"type": "countersign_approval", "approval_url": ..., ...})``. Resume it with
``Command(resume=...)`` once someone has approved on the Countersign page: the decision is then
re-checked on the server, which is the only source of truth (the resume value cannot approve
anything). Because LangGraph re-runs the node on resume, these calls get a deterministic
idempotency key (session + tool + arguments) so the re-run finds the same decision rather than
opening a new one. Pass ``idempotency_key=`` to choose your own.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
from typing import Any, Callable, Optional

from .._types import Decision
from ..client import Session, _canon
from ._util import tool_output

__all__ = ["protect_tool", "guard_with_interrupt", "approval_interrupt", "GuardedTool"]

InterruptFn = Callable[[Any], Any]


def _langgraph_interrupt() -> InterruptFn:
    try:
        from langgraph.types import interrupt  # type: ignore
    except ImportError as e:
        raise ImportError("interrupt-based approvals need `pip install countersign[langgraph]`") from e
    return interrupt


def _payload(tool: str, d: Decision) -> dict[str, Any]:
    approval = d.approval or {}
    return {
        "type": "countersign_approval",
        "tool": tool,
        "decision_id": d.decision_id,
        "approval_url": approval.get("url", ""),
        "approvers": approval.get("approvers"),
        "expires_at": approval.get("expires_at"),
        "message": (d.remedy or {}).get("message") or "A person must approve this exact request before it runs.",
        "args": d.args,
    }


def approval_interrupt(session: Session, tool: str, interrupt: Optional[InterruptFn] = None, *, is_async: bool = False) -> Callable[[Decision], Any]:
    """An ``on_approval`` handler for :meth:`Session.guard` that pauses the graph with ``interrupt()``
    and, on resume, re-checks the decision with Countersign."""

    def pause(d: Decision) -> None:
        (interrupt or _langgraph_interrupt())(_payload(tool, d))  # raises GraphInterrupt on first run

    if is_async:

        async def ahandler(d: Decision) -> Decision:
            pause(d)
            return await session.aget(d.decision_id)

        return ahandler

    def handler(d: Decision) -> Decision:
        pause(d)
        return session.get(d.decision_id)

    return handler


def _default_key(session: Session, tool: str) -> Callable[[dict[str, Any]], str]:
    def key(args: dict[str, Any]) -> str:
        return "lg-" + hashlib.sha256(f"{session.id}\x00{tool}\x00{_canon(args)}".encode()).hexdigest()

    return key


def guard_with_interrupt(session: Session, tool: str, fn: Callable[..., Any], interrupt: Optional[InterruptFn] = None, **guard_opts: Any) -> Callable[..., Any]:
    """Like :meth:`Session.guard`, but a pending approval pauses the graph via ``interrupt()``."""
    is_async = guard_opts.get("is_async")
    if is_async is None:
        is_async = inspect.iscoroutinefunction(fn)
    guard_opts["on_approval"] = approval_interrupt(session, tool, interrupt, is_async=is_async)
    guard_opts.setdefault("idempotency_key", _default_key(session, tool))
    return session.guard(tool, fn, **guard_opts)


class GuardedTool:
    """Framework-free stand-in with the LangChain tool surface (``name``, ``description``,
    ``args_schema``, ``invoke``, ``ainvoke``). Calls go through Countersign first."""

    def __init__(self, name: str, description: str, args_schema: Any, run: Callable[[dict[str, Any]], Any], arun: Callable[[dict[str, Any]], Any]) -> None:
        self.name = name
        self.description = description
        self.args_schema = args_schema
        self._run = run
        self._arun = arun

    @staticmethod
    def _args(input: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
        if isinstance(input, dict) and input.get("type") == "tool_call" and isinstance(input.get("args"), dict):
            input = input["args"]
        if input is None:
            return dict(kwargs)
        if isinstance(input, str):
            return {"input": input}
        return dict(input)

    def invoke(self, input: Any = None, config: Any = None, **kwargs: Any) -> Any:
        return self._run(self._args(input, kwargs))

    async def ainvoke(self, input: Any = None, config: Any = None, **kwargs: Any) -> Any:
        return await self._arun(self._args(input, kwargs))

    def __call__(self, input: Any = None, **kwargs: Any) -> Any:
        return self.invoke(input, **kwargs)

    def __repr__(self) -> str:
        return f"GuardedTool(name={self.name!r})"


def protect_tool(
    session: Session,
    tool: Any,
    tool_name: Optional[str] = None,
    *,
    interrupt_on_approval: bool = False,
    interrupt: Optional[InterruptFn] = None,
    **guard_opts: Any,
) -> Any:
    """Put a LangChain/LangGraph tool behind Countersign.

    :param tool_name: the Countersign tool id (defaults to ``tool.name``)
    :param interrupt_on_approval: pause the graph with ``interrupt()`` while a person approves
    :param interrupt: override the interrupt function (defaults to ``langgraph.types.interrupt``)
    :param guard_opts: passed to :meth:`Session.guard` (``on_approval``, ``rationale``, ...)
    """
    model_name = getattr(tool, "name", None) or getattr(tool, "__name__", None)
    if not model_name:
        raise ValueError("tool has no name; pass tool_name")
    cs_name = tool_name or model_name
    description = getattr(tool, "description", None) or inspect.getdoc(tool) or model_name
    args_schema = getattr(tool, "args_schema", None)

    def run_sync(canonical: dict[str, Any]) -> Any:
        if hasattr(tool, "invoke"):
            return tool.invoke(canonical)
        return tool(**canonical)

    async def run_async(canonical: dict[str, Any]) -> Any:
        if hasattr(tool, "ainvoke"):
            return await tool.ainvoke(canonical)
        if inspect.iscoroutinefunction(tool):
            return await tool(**canonical)
        return await asyncio.to_thread(run_sync, canonical)

    def make(fn: Callable[..., Any]) -> Callable[..., Any]:
        opts = dict(guard_opts)
        if interrupt_on_approval:
            return guard_with_interrupt(session, cs_name, fn, interrupt, **opts)
        return session.guard(cs_name, fn, **opts)

    guarded_sync = make(run_sync)
    guarded_async = make(run_async)

    def call_sync(args: dict[str, Any]) -> Any:
        return tool_output(guarded_sync(args))

    async def call_async(args: dict[str, Any]) -> Any:
        return tool_output(await guarded_async(args))

    try:
        from langchain_core.tools import BaseTool, StructuredTool  # type: ignore
    except ImportError:
        BaseTool = StructuredTool = None  # type: ignore[assignment,misc]

    if BaseTool is not None and isinstance(tool, BaseTool) and args_schema is not None:

        def func(**kw: Any) -> Any:
            return call_sync(kw)

        async def coroutine(**kw: Any) -> Any:
            return await call_async(kw)

        return StructuredTool.from_function(
            func=func,
            coroutine=coroutine,
            name=model_name,
            description=description,
            args_schema=args_schema,
            return_direct=getattr(tool, "return_direct", False),
        )
    return GuardedTool(model_name, description, args_schema, call_sync, call_async)
