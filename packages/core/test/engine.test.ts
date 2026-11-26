import { describe, expect, it } from "vitest";
import { commit, decide, newSession, parsePolicy, type CompiledPolicy, type ToolCall } from "../src/index";

const NOW = () => new Date("2026-11-25T14:00:00Z");

function policy(input: unknown): CompiledPolicy {
  const r = parsePolicy(input);
  if (!r.ok) throw new Error(JSON.stringify(r.errors));
  return r.policy;
}

const base = policy({
  default: "deny",
  allow: ["orders.lookup", "web.fetch", "customers.export"],
  tools: {
    "refund.create": {
      max: { amount: 500 },
      budget: { field: "amount", limit: 1000, per: "day" },
      approve_above: { amount: 200 },
    },
    "orders.delete": { approve: "always", two_person: true },
    "invoice.create": { recompute: ["total"] },
    "email.send": { outbound: true },
    "db.drop": { deny: true },
  },
  labels: { "web.fetch": "untrusted_input", "customers.export": ["customer_pii"] },
  block_outbound_when: ["untrusted_input", "customer_pii"],
});

const recompute = {
  "invoice.create": {
    total: (a: Record<string, unknown>) => {
      const items = a.items as { price: number; qty: number }[];
      return Math.round(items.reduce((s, i) => s + i.price * i.qty, 0) * 1.05 * 100) / 100;
    },
  },
};

function run(p: CompiledPolicy, calls: ToolCall[]) {
  const s = newSession();
  return calls.map((c) => {
    const d = decide(p, c, s, { now: NOW, recompute });
    commit(p, c, d, s, { now: NOW });
    return d;
  });
}

describe("parsePolicy", () => {
  it("rejects unknown keys with a path", () => {
    const r = parsePolicy({ tools: { x: { maxx: { a: 1 } } } });
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.errors[0]!.path).toBe("tools.x");
  });
  it("defaults to deny", () => {
    expect(policy({}).default).toBe("deny");
  });
});

describe("decide", () => {
  it("default-denies unknown tools", () => {
    const [d] = run(base, [{ tool: "shell.exec", args: {} }]);
    expect(d!.verdict).toBe("block");
  });

  it("allows allowlisted reads", () => {
    const [d] = run(base, [{ tool: "orders.lookup", args: { order: "A-1" } }]);
    expect(d!.verdict).toBe("allow");
  });

  it("enforces per-call max, approval threshold and cumulative budget", () => {
    const ds = run(base, [
      { tool: "refund.create", args: { amount: 120 } },
      { tool: "refund.create", args: { amount: 380 } },
      { tool: "refund.create", args: { amount: 2400 } },
      { tool: "refund.create", args: { amount: 450 } },
      { tool: "refund.create", args: { amount: 60 } },
    ]);
    expect(ds.map((d) => d.verdict)).toEqual(["allow", "approve", "block", "approve", "block"]);
    expect(ds[4]!.reasons.at(-1)).toMatch(/budget 1,010 \/ 1,000 exceeded/);
  });

  it("rejects non-numeric values for bounded fields", () => {
    const [d] = run(base, [{ tool: "refund.create", args: { amount: "380" } }]);
    expect(d!.verdict).toBe("block");
  });

  it("requires two-person approval when configured", () => {
    const [d] = run(base, [{ tool: "orders.delete", args: { ids: ["A-1"] } }]);
    expect(d!.verdict).toBe("approve");
    expect(d!.approval?.approvers).toBe(2);
  });

  it("overrides model math with the server value", () => {
    const [d] = run(base, [
      { tool: "invoice.create", args: { items: [{ price: 590, qty: 2 }], total: 1180 } },
    ]);
    expect(d!.verdict).toBe("override");
    expect(d!.args.total).toBe(1239);
    expect(d!.overrides.total).toEqual([1180, 1239]);
  });

  it("blocks outbound calls only after the session holds every listed label", () => {
    const ds = run(base, [
      { tool: "email.send", args: { to: "a@b.c" } },
      { tool: "web.fetch", args: { url: "https://x" } },
      { tool: "email.send", args: { to: "a@b.c" } },
      { tool: "customers.export", args: {} },
      { tool: "email.send", args: { to: "a@b.c" } },
    ]);
    expect(ds.map((d) => d.verdict)).toEqual(["allow", "allow", "allow", "allow", "block"]);
  });

  it("blocks denied tools and missing recompute functions", () => {
    expect(run(base, [{ tool: "db.drop", args: {} }])[0]!.verdict).toBe("block");
    const s = newSession();
    const d = decide(base, { tool: "invoice.create", args: { total: 1 } }, s, { now: NOW });
    expect(d.verdict).toBe("block");
  });

  it("is deterministic and does not mutate state", () => {
    const s = newSession();
    const call = { tool: "refund.create", args: { amount: 300 } };
    const a = decide(base, call, s, { now: NOW });
    const b = decide(base, call, s, { now: NOW });
    expect(a).toEqual(b);
    expect(s.spent.size).toBe(0);
  });
});
