# @countersign/sdk

Wrap any agent tool so every call is checked by Countersign before it runs. See the [repository README](../../README.md) for `session.guard` and `session.remote`.

## Framework adapters

Both adapters keep Countersign's contract: your function receives the canonical arguments Countersign approved (possibly corrected), and a call that did not run comes back to the model as a short JSON string instead of an exception:

```json
{ "status": "blocked", "message": "refund exceeds the order total", "remedy": { "action": "reduce", "message": "Refund at most $120." } }
{ "status": "pending_approval", "message": "A manager must approve this.", "approval_url": "https://…/approve/dec_1", "decision_id": "dec_1" }
```

### OpenAI Agents SDK (`@countersign/sdk/openai-agents`)

```ts
import { Agent, run, tool } from "@openai/agents";
import { z } from "zod";
import { Countersign } from "@countersign/sdk";
import { countersignTool, protectTools } from "@countersign/sdk/openai-agents";

const session = new Countersign({ url, token, principal: "support-agent" }).session();

const refund = countersignTool(session, {
  name: "payments::refund.create",          // the id your policy matches; the model sees "payments__refund_create"
  description: "Refund an order",
  parameters: z.object({ order_id: z.string(), amount: z.number() }),
  execute: (args) => payments.refund(args),  // args is typed from the zod schema
  onApproval: "return",                      // or "wait" to hold the call until a person decides
});

// Tools you already have: Countersign checks the call, then the original invoke runs with the approved arguments.
const [lookup] = protectTools(session, [tool({ name: "crm_get", /* … */ })], (n) => ({ crm_get: "crm::customers.get" })[n]!);

await run(new Agent({ name: "support", tools: [refund, lookup] }), "Refund order A-1042");
```

### LangChain / LangGraph (`@countersign/sdk/langgraph`)

When a call needs a person, the tool pauses the graph with LangGraph's `interrupt()`. Resume after the approval; the resume value is only a signal to look again, and the tool runs only when Countersign reports the decision as ready.

```ts
import { Command, MemorySaver } from "@langchain/langgraph";
import { createReactAgent } from "@langchain/langgraph/prebuilt";
import { countersignLangChainTool } from "@countersign/sdk/langgraph";

const session = cs.session(threadId); // keep the session id stable per thread so resumes match

const refund = countersignLangChainTool(session, {
  name: "payments::refund.create",
  description: "Refund an order",
  schema: z.object({ order_id: z.string(), amount: z.number() }),
  func: (args) => payments.refund(args),
  // approval: "interrupt" (default) | "return" | "wait"
});

const agent = createReactAgent({ llm, tools: [refund], checkpointer: new MemorySaver() });
const config = { configurable: { thread_id: threadId } };

const r = await agent.invoke({ messages: [{ role: "user", content: "Refund A-1042" }] }, config);
// r.__interrupt__[0].value -> { type: "countersign_approval", decision_id, approval_url, message }

// …after a person approves on approval_url:
await agent.invoke(new Command({ resume: true }), config);
```

On resume LangGraph re-runs the tool from the start, so each call sends an idempotency key (the tool call id, or a hash of the arguments) and gets the original decision back rather than opening a second approval. For your own graph nodes, `withApprovalInterrupt(session, name, fn)` gives the same behaviour and returns the SDK's `Guarded` result.

Run the adapter tests with `pnpm --filter @countersign/sdk test`.
