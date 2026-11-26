import assert from "node:assert/strict";
import { test } from "node:test";
import { AIMessage, type ToolMessage } from "@langchain/core/messages";
import { Command, END, MemorySaver, MessagesAnnotation, START, StateGraph } from "@langchain/langgraph";
import { ToolNode } from "@langchain/langgraph/prebuilt";
import { z } from "zod";
import { countersignLangChainTool, withApprovalInterrupt, type CountersignInterrupt } from "../src/adapters/langgraph";
import { fakeCountersign } from "./fake-server";

const schema = z.object({ order_id: z.string(), amount: z.number() });

test("allowed call runs with canonical args and returns the result", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "allow" }, (_t, a) => ({ ...a, amount: 120 }));
  const refund = countersignLangChainTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    schema,
    func: (args) => {
      const amount: number = args.amount; // zod inference is preserved
      return `refunded ${args.order_id} ${amount}`;
    },
  });
  assert.equal(refund.name, "payments__refund_create");
  assert.equal(await refund.invoke({ order_id: "A-1", amount: 480 }), "refunded A-1 120");
  assert.deepEqual(fake.commits, [{ id: "dec_1", ok: true }]);
});

test("blocked call does not run and returns readable JSON", async () => {
  const fake = fakeCountersign({});
  let ran = false;
  const refund = countersignLangChainTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    schema,
    func: () => ((ran = true), "nope"),
  });
  const out = JSON.parse(String(await refund.invoke({ order_id: "A-1", amount: 480 })));
  assert.equal(ran, false);
  assert.equal(out.status, "blocked");
  assert.equal(out.remedy.action, "reduce");
});

test("approval: return hands pending info to the model", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  const refund = countersignLangChainTool(fake.cs.session("s1"), { name: "payments::refund.create", description: "Refund", schema, approval: "return", func: () => "nope" });
  const out = JSON.parse(String(await refund.invoke({ order_id: "A-1", amount: 120 })));
  assert.equal(out.status, "pending_approval");
  assert.equal(out.approval_url, "http://cs.test/approve/dec_1");
});

/** START -> ToolNode -> END, with a checkpointer so interrupt() can pause and resume. */
function graphWith(tools: ConstructorParameters<typeof ToolNode>[0]) {
  return new StateGraph(MessagesAnnotation).addNode("tools", new ToolNode(tools)).addEdge(START, "tools").addEdge("tools", END).compile({ checkpointer: new MemorySaver() });
}
const callRefund = (amount: number) => ({
  messages: [new AIMessage({ content: "", tool_calls: [{ id: "call_1", name: "payments__refund_create", args: { order_id: "A-1", amount } }] })],
});

test("pending call interrupts the graph; resume runs it only once approved", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  const runs: unknown[] = [];
  const refund = countersignLangChainTool(fake.cs.session("thread-1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    schema,
    pollMs: 5,
    func: (args) => (runs.push(args), `refunded ${args.amount}`),
  });
  const graph = graphWith([refund]);
  const config = { configurable: { thread_id: "thread-1" } };

  const paused = await graph.invoke(callRefund(120), config);
  const interrupts = (paused as { __interrupt__?: { value: CountersignInterrupt }[] }).__interrupt__;
  assert.equal(interrupts?.length, 1);
  assert.deepEqual(interrupts![0]!.value, {
    type: "countersign_approval",
    tool: "payments::refund.create",
    decision_id: "dec_1",
    approval_url: "http://cs.test/approve/dec_1",
    message: "A manager must approve refunds over $100.",
  });
  assert.equal(runs.length, 0);

  fake.approve("dec_1");
  const done = await graph.invoke(new Command({ resume: true }), config);
  const last = done.messages.at(-1) as ToolMessage;
  assert.equal(last.content, "refunded 120");
  assert.equal(runs.length, 1);
  assert.deepEqual(fake.commits, [{ id: "dec_1", ok: true }]);
  // Every decide on resume carried the tool call's idempotency key, so only one decision exists.
  assert.equal(fake.decisions.size, 1);
  assert.ok(fake.decideCalls.every((c) => c.idempotency_key === "lg:call:call_1"));
});

test("resume before approval keeps polling and runs once a person approves", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  const runs: unknown[] = [];
  const refund = countersignLangChainTool(fake.cs.session("thread-2"), { name: "payments::refund.create", description: "Refund", schema, pollMs: 5, func: (a) => (runs.push(a), "ok") });
  const graph = graphWith([refund]);
  const config = { configurable: { thread_id: "thread-2" } };
  await graph.invoke(callRefund(120), config);

  setTimeout(() => fake.approve("dec_1"), 30);
  const done = await graph.invoke(new Command({ resume: true }), config);
  assert.equal((done.messages.at(-1) as ToolMessage).content, "ok");
  assert.equal(runs.length, 1);
});

test("a rejected decision never runs, even after resume", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  let ran = false;
  const refund = countersignLangChainTool(fake.cs.session("thread-3"), { name: "payments::refund.create", description: "Refund", schema, pollMs: 5, func: () => ((ran = true), "x") });
  const graph = graphWith([refund]);
  const config = { configurable: { thread_id: "thread-3" } };
  await graph.invoke(callRefund(120), config);

  fake.decisions.get("dec_1")!.status = "denied";
  const done = await graph.invoke(new Command({ resume: { approved: true } }), config); // the resume value is not trusted
  const out = JSON.parse(String((done.messages.at(-1) as ToolMessage).content));
  assert.equal(out.status, "denied");
  assert.equal(ran, false);
});

test("withApprovalInterrupt works in a plain graph node", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  const refund = withApprovalInterrupt(fake.cs.session("thread-4"), "payments::refund.create", (a: { order_id: string; amount: number }) => `refunded ${a.amount}`, { pollMs: 5 });
  const graph = new StateGraph(MessagesAnnotation)
    .addNode("pay", async () => {
      const r = await refund({ order_id: "A-1", amount: 120 });
      return { messages: [new AIMessage(r.status === "ok" ? r.result : r.status)] };
    })
    .addEdge(START, "pay")
    .addEdge("pay", END)
    .compile({ checkpointer: new MemorySaver() });
  const config = { configurable: { thread_id: "thread-4" } };
  const paused = await graph.invoke({ messages: [] }, config);
  assert.equal((paused as { __interrupt__?: unknown[] }).__interrupt__?.length, 1);
  fake.approve("dec_1");
  const done = await graph.invoke(new Command({ resume: true }), config);
  assert.equal(done.messages.at(-1)!.content, "refunded 120");
  assert.equal(fake.decisions.size, 1);
});
