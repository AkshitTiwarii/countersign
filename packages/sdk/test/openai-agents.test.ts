import assert from "node:assert/strict";
import { test } from "node:test";
import { RunContext, tool } from "@openai/agents";
import { z } from "zod";
import { countersignTool, protectTools } from "../src/adapters/openai-agents";
import { fakeCountersign } from "./fake-server";

const params = z.object({ order_id: z.string(), amount: z.number() });
const ctx = () => new RunContext({});

test("allowed call runs with canonical args, commits, and returns the result", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "allow" }, (_t, a) => ({ ...a, amount: 120 }));
  const seen: unknown[] = [];
  const refund = countersignTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    parameters: params,
    execute: (args) => {
      const amount: number = args.amount; // zod inference is preserved
      seen.push(args);
      return `refunded ${args.order_id} ${amount}`;
    },
  });
  assert.equal(refund.name, "payments__refund_create");
  const out = await refund.invoke(ctx(), JSON.stringify({ order_id: "A-1", amount: 480 }));
  assert.equal(out, "refunded A-1 120");
  assert.deepEqual(seen, [{ order_id: "A-1", amount: 120 }]);
  assert.deepEqual(fake.commits, [{ id: "dec_1", ok: true }]);
});

test("blocked call does not run and returns readable JSON", async () => {
  const fake = fakeCountersign({});
  let ran = false;
  const refund = countersignTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    parameters: params,
    execute: () => {
      ran = true;
      return "nope";
    },
  });
  const out = JSON.parse(String(await refund.invoke(ctx(), JSON.stringify({ order_id: "A-1", amount: 480 }))));
  assert.equal(ran, false);
  assert.equal(out.status, "blocked");
  assert.equal(out.message, "refund exceeds the order total");
  assert.deepEqual(out.remedy, { action: "reduce", message: "Refund at most the order total ($120)." });
  assert.equal(fake.commits.length, 0);
});

test("pending call returns approval info and does not run", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  let ran = false;
  const refund = countersignTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    parameters: params,
    execute: () => {
      ran = true;
      return "nope";
    },
  });
  const out = JSON.parse(String(await refund.invoke(ctx(), JSON.stringify({ order_id: "A-1", amount: 120 }))));
  assert.equal(ran, false);
  assert.deepEqual(out, { status: "pending_approval", message: "A manager must approve refunds over $100.", approval_url: "http://cs.test/approve/dec_1", decision_id: "dec_1" });
});

test("onApproval: wait holds the call until approved, then runs", async () => {
  const fake = fakeCountersign({ "payments::refund.create": "approve" });
  const refund = countersignTool(fake.cs.session("s1"), {
    name: "payments::refund.create",
    description: "Refund an order",
    parameters: params,
    onApproval: "wait",
    pollMs: 5,
    execute: (args) => `refunded ${args.amount}`,
  });
  setTimeout(() => fake.approve("dec_1"), 20);
  assert.equal(await refund.invoke(ctx(), JSON.stringify({ order_id: "A-1", amount: 120 })), "refunded 120");
  assert.deepEqual(fake.commits, [{ id: "dec_1", ok: true }]);
});

test("protectTools guards existing function tools and leaves the rest alone", async () => {
  const fake = fakeCountersign({ "crm::customers.get": "allow" }, (t, a) => (t === "crm::customers.get" ? { ...a, id: "cus_canonical" } : a));
  const ran: string[] = [];
  const lookup = tool({ name: "crm_get", description: "Look up", parameters: z.object({ id: z.string() }), execute: ({ id }) => (ran.push(`get:${id}`), `customer ${id}`) });
  const email = tool({ name: "email_send", description: "Send", parameters: z.object({ to: z.string() }), execute: ({ to }) => (ran.push(`send:${to}`), "sent") });
  const names: Record<string, string> = { crm_get: "crm::customers.get", email_send: "email::send" };
  const [g1, g2] = protectTools(fake.cs.session("s1"), [lookup, email], (n) => names[n]!);

  assert.equal(await g1!.invoke(ctx(), JSON.stringify({ id: "cus_1" })), "customer cus_canonical");
  const blocked = JSON.parse(String(await g2!.invoke(ctx(), JSON.stringify({ to: "x@evil.test" }))));
  assert.equal(blocked.status, "blocked");
  assert.deepEqual(ran, ["get:cus_canonical"]);
  assert.deepEqual(fake.decideCalls.map((c) => c.tool), ["crm::customers.get", "email::send"]);
  assert.equal(g1!.needsApproval, lookup.needsApproval);
});

test("protectTools fails closed on non-JSON arguments", async () => {
  const fake = fakeCountersign({ t: "allow" });
  let ran = false;
  const t = tool({ name: "t", description: "t", parameters: z.object({}), execute: () => ((ran = true), "x") });
  const [g] = protectTools(fake.cs.session("s1"), [t]);
  const out = JSON.parse(String(await g!.invoke(ctx(), "not json")));
  assert.equal(out.status, "blocked");
  assert.equal(ran, false);
  assert.equal(fake.decideCalls.length, 0);
});
