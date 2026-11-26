# countersign (Python)

Python client for [Countersign](../../README.md), the deterministic action firewall for AI agents.
It mirrors the TypeScript SDK (`@countersign/sdk`): every tool call is decided by the Countersign
server before it runs. Blocked or held calls come back as a structured result the model can act on,
never as an exception, and if Countersign can't be reached the call is **blocked** (fail closed).

Zero runtime dependencies (stdlib `urllib`). Async tools use `httpx` when it is installed and fall
back to the stdlib client in a thread otherwise.

```bash
pip install countersign                  # core
pip install "countersign[async]"         # native async transport (httpx)
pip install "countersign[openai-agents]" # OpenAI Agents SDK adapter
pip install "countersign[langgraph]"     # LangChain / LangGraph adapter
```

## Quickstart

```python
import os
from countersign import Countersign

cs = Countersign("http://127.0.0.1:7070", os.environ["COUNTERSIGN_AGENT_TOKEN"], principal="support-agent")
session = cs.session()  # one per agent run

lookup = session.guard("crm::customers.get", lambda args: crm.get(args["id"]))    # you run it
refund = session.remote("payments::refund.create", on_approval="return")           # Countersign runs it with the API key

r = refund({"order_id": "A-1042", "customer": "cus_88", "amount": 12000})
# r.status: "ok" | "blocked" | "pending_approval" | "denied" | "expired"
if r.status == "ok":
    print(r.result, r.corrected)          # corrected: fields Countersign changed (e.g. a recomputed total)
elif r.status == "pending_approval":
    print("Ask a person to approve:", r.approval_url)
else:
    print(r.get("reason") or r.message, r.get("remedy"))
```

`Guarded` is a frozen dataclass that also reads like a dict (`r["status"]`, `dict(r)`, `r.to_json()`).

Your function receives the **canonical** arguments Countersign approved (possibly corrected), never
the model's raw output. After it returns, the outcome is committed (`ok: true`); if it raises, the
call is committed as failed (`ok: false`, releasing reserved budget) and the exception propagates.

### Options for `guard` / `remote`

| Option | Meaning |
| --- | --- |
| `on_approval="return"` | Return `pending_approval` immediately so the agent can tell the user (default). |
| `on_approval="wait"` | Poll until a person decides (`poll_interval=1.5`, `wait_timeout=900` seconds). |
| `rationale=` | String or `fn(args) -> str`; shown to approvers as unverified. |
| `idempotency_key=` | String or `fn(args) -> str`; a retry returns the original decision instead of a new one. |
| `unpack=True` | Call `fn(**args)` instead of `fn(args)`. |

`async def` tools give an async wrapper (`await guarded(args)`); use `remote(..., is_async=True)` for
an async server-executed tool. Low-level calls are available too: `session.decide()`, `get()`,
`commit()`, `execute()` and their `a*` async forms, which raise `CountersignError`.

## OpenAI Agents SDK

```python
from agents import Agent, function_tool
from countersign.adapters.openai_agents import countersign_tool, protect_function_tool

@function_tool
@countersign_tool(session, name="payments::refund.create")
def refund(order_id: str, amount: int) -> str:
    """Refund an order."""
    return payments.refund(order_id, amount)

existing = protect_function_tool(session, function_tool(send_email), tool_name="mail::send")
agent = Agent(name="support", tools=[refund, existing])
```

The signature, type hints and docstring are preserved, so the tool schema is unchanged. A leading
`RunContextWrapper`/`ToolContext` parameter is passed through and never sent to Countersign. When a
call is not allowed the tool returns JSON such as
`{"status":"blocked","reason":"...","remedy":{"action":"reduce","message":"..."}}`.

## LangChain / LangGraph

```python
from langgraph.prebuilt import ToolNode
from countersign.adapters.langgraph import protect_tool

safe_refund = protect_tool(session, refund_tool, tool_name="payments::refund.create", interrupt_on_approval=True)
node = ToolNode([safe_refund])
```

With `interrupt_on_approval=True`, a held call pauses the graph with
`interrupt({"type": "countersign_approval", "approval_url": ..., "decision_id": ...})`. After a person
approves on the Countersign page, resume with `Command(resume=True)`: the decision is re-checked on the
server (the resume value cannot approve anything). These calls get a deterministic idempotency key
(session + tool + args) so the re-run node finds the same decision. `guard_with_interrupt(session,
tool, fn)` does the same for a plain function.

## Tests

```bash
cd packages/python && python -m pytest -q
```

The tests run against a fake in-process Countersign server; no framework install is needed.

## Limits

- With the SDK alone the agent process may still hold downstream credentials. For production, use
  `remote()` tools (`execute:` in `countersign.yaml`) so keys live only in Countersign.
- `on_approval="wait"` in a sync tool blocks its thread while polling.
- The LangGraph default idempotency key means an identical call repeated in the same session returns
  the earlier decision (for example `blocked` once executed). Pass `idempotency_key=` to change this.

License: Apache-2.0.
