"""Countersign for the OpenAI Agents SDK (``pip install openai-agents``).

Three ways in, all without importing ``agents`` at module load:

1. Decorate a plain function, then hand it to ``@function_tool`` as usual::

       @function_tool
       @countersign_tool(session, name="payments::refund.create")
       def refund(order_id: str, amount: int) -> str: ...

   ``functools.wraps`` keeps the signature, type hints and docstring, so the JSON schema the model
   sees is unchanged. A leading ``RunContextWrapper``/``ToolContext`` parameter is passed through.

2. ``countersign_function_tool(session, name=...)``: the two decorators above in one.

3. ``protect_function_tool(session, tool)``: wrap an existing ``FunctionTool`` (anything with
   ``name`` and ``on_invoke_tool(ctx, input_json)``), e.g. one built by ``function_tool(fn)``.

When a call is allowed the wrapped function runs with the canonical (possibly corrected) arguments
Countersign approved and its result is returned unchanged. Otherwise the tool returns a JSON string
like ``{"status":"blocked","reason":...,"remedy":{...}}`` or ``{"status":"pending_approval",
"approval_url":...}`` that the model can read; nothing is raised into the agent loop.

The SDK's own ``needs_approval`` / tool guardrails are complementary: Countersign is the
deterministic, server-side check with budgets, data-flow rules and an audit chain.
"""

from __future__ import annotations

import copy
import functools
import inspect
import json
from typing import Any, Callable, Optional

from ..client import Session
from ._util import invalid_args, tool_output

__all__ = ["countersign_tool", "countersign_function_tool", "guarded_function", "protect_function_tool"]

_CONTEXT_TYPES = ("RunContextWrapper", "ToolContext")


def _context_param(sig: inspect.Signature) -> Optional[str]:
    params = list(sig.parameters.values())
    if not params:
        return None
    ann = params[0].annotation
    label = ann if isinstance(ann, str) else getattr(ann, "__name__", None) or repr(ann)
    return params[0].name if any(t in str(label) for t in _CONTEXT_TYPES) else None


def guarded_function(session: Session, tool_name: str, func: Callable[..., Any], **guard_opts: Any) -> Callable[..., Any]:
    """Return ``func`` wrapped so each call is decided by Countersign under ``tool_name``.

    The wrapper keeps ``func``'s signature. ``guard_opts`` are passed to :meth:`Session.guard`
    (``on_approval``, ``rationale``, ``idempotency_key``, ``wait_timeout``, ``poll_interval``).
    """
    sig = inspect.signature(func)
    if any(p.kind is p.VAR_POSITIONAL for p in sig.parameters.values()):
        raise TypeError("guarded tools cannot take *args; use named parameters")
    ctx_name = _context_param(sig)

    def split(a: tuple[Any, ...], kw: dict[str, Any]) -> tuple[list[Any], dict[str, Any]]:
        bound = sig.bind(*a, **kw)
        bound.apply_defaults()  # the policy sees exactly what will run
        args: dict[str, Any] = {}
        ctx: list[Any] = []
        for name, value in bound.arguments.items():
            p = sig.parameters[name]
            if name == ctx_name:
                ctx = [value]
            elif p.kind is p.VAR_KEYWORD:
                args.update(value)
            else:
                args[name] = value
        return ctx, args

    if inspect.iscoroutinefunction(func):

        @functools.wraps(func)
        async def awrapper(*a: Any, **kw: Any) -> Any:
            ctx, args = split(a, kw)

            async def call(canonical: dict[str, Any]) -> Any:
                return await func(*ctx, **canonical)

            return tool_output(await session.guard(tool_name, call, **guard_opts)(args))

        return awrapper

    @functools.wraps(func)
    def wrapper(*a: Any, **kw: Any) -> Any:
        ctx, args = split(a, kw)
        return tool_output(session.guard(tool_name, lambda canonical: func(*ctx, **canonical), **guard_opts)(args))

    return wrapper


def countersign_tool(session: Session, name: Optional[str] = None, **guard_opts: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator form of :func:`guarded_function`. ``name`` is the Countersign tool id
    (defaults to the function name); the model-facing tool name is unchanged."""

    def deco(func: Callable[..., Any]) -> Callable[..., Any]:
        return guarded_function(session, name or func.__name__, func, **guard_opts)

    return deco


def countersign_function_tool(session: Session, name: Optional[str] = None, *, function_tool_kwargs: Optional[dict[str, Any]] = None, **guard_opts: Any) -> Callable[[Callable[..., Any]], Any]:
    """``@function_tool`` and ``@countersign_tool`` in one. Requires ``openai-agents``."""

    def deco(func: Callable[..., Any]) -> Any:
        try:
            from agents import function_tool  # type: ignore
        except ImportError as e:  # pragma: no cover - depends on environment
            raise ImportError("countersign_function_tool needs `pip install countersign[openai-agents]`") from e
        return function_tool(guarded_function(session, name or func.__name__, func, **guard_opts), **(function_tool_kwargs or {}))

    return deco


def protect_function_tool(session: Session, tool: Any, tool_name: Optional[str] = None, **guard_opts: Any) -> Any:
    """Wrap an existing ``FunctionTool`` (duck-typed: ``name`` + async ``on_invoke_tool(ctx, input)``).

    Returns a copy whose ``on_invoke_tool`` asks Countersign first and passes the canonical
    arguments (as JSON) to the original. A plain callable is wrapped with :func:`guarded_function`.
    """
    original = getattr(tool, "on_invoke_tool", None)
    if original is None:
        if callable(tool):
            return guarded_function(session, tool_name or tool.__name__, tool, **guard_opts)
        raise TypeError("expected a FunctionTool (with on_invoke_tool) or a function")
    name = tool_name or getattr(tool, "name", None)
    if not name:
        raise ValueError("tool_name is required for a tool without a name")

    async def on_invoke_tool(ctx: Any, input: str) -> Any:
        try:
            args = json.loads(input) if input else {}
        except ValueError:
            return invalid_args("tool arguments were not valid JSON")
        if not isinstance(args, dict):
            return invalid_args("tool arguments must be a JSON object")

        async def call(canonical: dict[str, Any]) -> Any:
            r = original(ctx, json.dumps(canonical))
            return await r if inspect.isawaitable(r) else r

        return tool_output(await session.guard(name, call, **guard_opts)(args))

    wrapped = copy.copy(tool)
    object.__setattr__(wrapped, "on_invoke_tool", on_invoke_tool)  # works for frozen dataclasses too
    return wrapped
