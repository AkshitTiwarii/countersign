"""Adapters, tested with stub tool objects (no framework install required)."""

from __future__ import annotations

import asyncio
import inspect
import json
from dataclasses import dataclass
from typing import Any, Awaitable, Callable

import pytest

from countersign.adapters.langgraph import GuardedTool, guard_with_interrupt, protect_tool
from countersign.adapters.openai_agents import countersign_tool, guarded_function, protect_function_tool


class RunContextWrapper:  # stand-in for agents.RunContextWrapper
    def __init__(self, context: Any) -> None:
        self.context = context


# ---------------- OpenAI Agents SDK ----------------

def test_countersign_tool_keeps_signature_and_uses_canonical_args(fake, session):
    fake.rule("payments::refund.create", corrections={"amount": 12000})

    @countersign_tool(session, name="payments::refund.create")
    def refund(order_id: str, amount: int, currency: str = "usd") -> str:
        """Refund an order."""
        return f"refunded {amount} {currency} on {order_id}"

    sig = inspect.signature(refund)
    assert list(sig.parameters) == ["order_id", "amount", "currency"]
    assert refund.__doc__ == "Refund an order." and refund.__name__ == "refund"
    assert refund("A-1", 48000) == "refunded 12000 usd on A-1"
    decide = fake.calls("POST", "/v1/decide")[0][2]
    assert decide["tool"] == "payments::refund.create"
    assert decide["args"] == {"order_id": "A-1", "amount": 48000, "currency": "usd"}


def test_countersign_tool_blocked_and_pending_return_json(fake, session):
    fake.rule("mail::send", verdict="block", reason="egress blocked", remedy={"action": "stop", "message": "Do not send."})
    fake.rule("payments::refund.create", verdict="approve")

    @countersign_tool(session, name="mail::send")
    def send(to: str) -> str:
        pytest.fail("must not run")

    @countersign_tool(session, name="payments::refund.create")
    def refund(amount: int) -> str:
        pytest.fail("must not run")

    blocked = json.loads(send(to="x@evil.test"))
    assert blocked["status"] == "blocked" and blocked["remedy"]["action"] == "stop"
    pending = json.loads(refund(amount=5))
    assert pending["status"] == "pending_approval" and pending["approval_url"].startswith(fake.url)


def test_guarded_function_passes_context_and_supports_async(fake, session):
    fake.rule("crm::customers.get")

    async def lookup(ctx: RunContextWrapper, customer_id: str) -> str:
        return f"{ctx.context['tenant']}:{customer_id}"

    g = guarded_function(session, "crm::customers.get", lookup)
    assert inspect.iscoroutinefunction(g)
    assert asyncio.run(g(RunContextWrapper({"tenant": "acme"}), "cus_1")) == "acme:cus_1"
    assert fake.calls("POST", "/v1/decide")[0][2]["args"] == {"customer_id": "cus_1"}  # context not sent


@dataclass(frozen=True)
class StubFunctionTool:  # shape of agents.FunctionTool
    name: str
    description: str
    params_json_schema: dict
    on_invoke_tool: Callable[[Any, str], Awaitable[Any]]


def test_protect_function_tool_wraps_on_invoke_tool(fake, session):
    fake.rule("payments::refund.create", corrections={"amount": 100})
    seen = []

    async def invoke(ctx: Any, input: str) -> str:
        seen.append(json.loads(input))
        return "done"

    tool = StubFunctionTool("refund", "Refund", {"type": "object"}, invoke)
    safe = protect_function_tool(session, tool, tool_name="payments::refund.create")
    assert safe.name == "refund" and safe is not tool and tool.on_invoke_tool is invoke

    assert asyncio.run(safe.on_invoke_tool(None, '{"amount": 9999}')) == "done"
    assert seen == [{"amount": 100}]
    assert json.loads(asyncio.run(safe.on_invoke_tool(None, "not json")))["status"] == "blocked"

    fake.rule("refund", verdict="block", reason="nope")
    other = protect_function_tool(session, tool)  # defaults to the tool's own name
    assert json.loads(asyncio.run(other.on_invoke_tool(None, "{}")))["reason"] == "nope"
    assert len(seen) == 1


# ---------------- LangChain / LangGraph ----------------

class StubTool:  # duck-typed LangChain tool
    name = "lookup_customer"
    description = "Look up a customer"
    args_schema = None

    def __init__(self) -> None:
        self.calls: list[dict] = []

    def invoke(self, input: dict, config: Any = None) -> str:
        self.calls.append(input)
        return f"customer {input['id']}"

    async def ainvoke(self, input: dict, config: Any = None) -> str:
        return self.invoke(input)


def test_protect_tool_allowed_and_blocked(fake, session):
    fake.rule("crm::customers.get", corrections={"id": "cus_1"})
    stub = StubTool()
    safe = protect_tool(session, stub, tool_name="crm::customers.get")
    assert isinstance(safe, GuardedTool) and safe.name == "lookup_customer"
    assert safe.invoke({"id": "CUS-1"}) == "customer cus_1"
    assert stub.calls == [{"id": "cus_1"}]
    assert asyncio.run(safe.ainvoke({"type": "tool_call", "id": "c1", "name": "lookup_customer", "args": {"id": "z"}})) == "customer cus_1"

    fake.rule("lookup_customer", verdict="block", reason="not allowed")
    blocked = json.loads(protect_tool(session, stub).invoke({"id": "q"}))
    assert blocked == {"status": "blocked", "decision_id": blocked["decision_id"], "reason": "not allowed"}
    assert len(stub.calls) == 2


def test_protect_tool_plain_function(fake, session):
    fake.rule("add")

    def add(a: int, b: int) -> int:
        """Add numbers."""
        return a + b

    safe = protect_tool(session, add)
    assert safe.invoke({"a": 1, "b": 2}) == 3 and safe.description == "Add numbers."


class Paused(Exception):  # stand-in for langgraph.errors.GraphInterrupt
    pass


def make_interrupt(state: dict) -> Callable[[Any], Any]:
    def interrupt(payload: Any) -> Any:
        state["payloads"].append(payload)
        if not state["resuming"]:
            raise Paused(payload)
        return state.get("resume_value")

    return interrupt


def test_interrupt_then_resume_after_approval_runs_same_decision(fake, session):
    fake.rule("payments::refund.create", verdict="approve")
    state = {"payloads": [], "resuming": False}
    ran = []
    refund = guard_with_interrupt(session, "payments::refund.create", lambda a: ran.append(a) or "refunded", interrupt=make_interrupt(state))

    with pytest.raises(Paused):
        refund({"order_id": "A-1", "amount": 12000})
    payload = state["payloads"][0]
    assert payload["type"] == "countersign_approval" and payload["approval_url"].startswith(fake.url)
    assert ran == []

    fake.approve(payload["decision_id"])
    state["resuming"] = True  # LangGraph re-runs the node from the top on resume
    r = refund({"order_id": "A-1", "amount": 12000})
    assert r.ok and r.decision_id == payload["decision_id"] and ran == [{"order_id": "A-1", "amount": 12000}]
    assert len(fake.decisions) == 1  # the re-run found the same decision via the idempotency key
    assert len(state["payloads"]) == 1


def test_resume_before_approval_rechecks_server_and_stays_pending(fake, session):
    fake.rule("payments::refund.create", verdict="approve")
    state = {"payloads": [], "resuming": True, "resume_value": {"approved": True}}  # resume value is ignored
    refund = guard_with_interrupt(session, "payments::refund.create", lambda a: pytest.fail("must not run"), interrupt=make_interrupt(state))
    r = refund({"amount": 1})
    assert r.status == "pending_approval"
    assert len(fake.calls("GET", "/v1/decisions/")) == 1


def test_protect_tool_with_interrupt_async(fake, session):
    fake.rule("payments::refund.create", verdict="approve")
    state = {"payloads": [], "resuming": False}
    stub = StubTool()
    safe = protect_tool(session, stub, tool_name="payments::refund.create", interrupt_on_approval=True, interrupt=make_interrupt(state))
    with pytest.raises(Paused):
        asyncio.run(safe.ainvoke({"id": "r1"}))
    fake.approve(state["payloads"][0]["decision_id"])
    state["resuming"] = True
    assert asyncio.run(safe.ainvoke({"id": "r1"})) == "customer r1"


def test_real_langchain_tool_becomes_structured_tool(fake, session):
    lc_tools = pytest.importorskip("langchain_core.tools")

    @lc_tools.tool
    def get_weather(city: str) -> str:
        """Get the weather for a city."""
        return f"sunny in {city}"

    fake.rule("weather::get", corrections={"city": "Paris"})
    safe = protect_tool(session, get_weather, tool_name="weather::get")
    assert isinstance(safe, lc_tools.BaseTool) and safe.name == "get_weather"
    assert safe.invoke({"city": "paris "}) == "sunny in Paris"
    assert asyncio.run(safe.ainvoke({"city": "x"})) == "sunny in Paris"

    fake.rule("weather::get", verdict="block", reason="no weather today")
    assert json.loads(safe.invoke({"city": "Rome"}))["reason"] == "no weather today"
