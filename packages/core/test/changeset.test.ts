import { describe, expect, it } from "vitest";
import {
  compile,
  compensationFor,
  decide,
  evaluate,
  evaluateChangeSet,
  checkOperation,
  executionOrder,
  newSession,
  parsePolicy,
  resolveMandate,
  resolveRefs,
  type CompiledPolicy,
  type StagedOp,
} from "../src/index";

const ev = (src: string, scope: Record<string, unknown> = {}) => evaluate(compile(src), scope);

describe("list functions", () => {
  const xs = [
    { id: "a", amount: 10, ok: true },
    { id: "b", amount: 20, ok: false },
    { id: "a", amount: 5, ok: true },
  ];
  it("count, where, distinct, any, all, values", () => {
    expect(ev("count(xs)", { xs })).toBe(3);
    expect(ev("count(xs, ok)", { xs })).toBe(2);
    expect(ev("sum(where(xs, ok), amount)", { xs })).toBe(15);
    expect(ev("distinct(xs, id)", { xs })).toBe(2);
    expect(ev("any(xs, amount > 15)", { xs })).toBe(true);
    expect(ev("all(xs, amount > 1)", { xs })).toBe(true);
    expect(ev('"b" in values(xs, id)', { xs })).toBe(true);
    // Inner expressions can still read the outer scope.
    expect(ev("all(xs, amount <= limit)", { xs, limit: 20 })).toBe(true);
    expect(ev("all(xs, id in values(ys, it))", { xs, ys: ["a", "b"] })).toBe(true);
  });
  it("fails closed on bad input", () => {
    expect(() => ev("where(xs)", { xs })).toThrow();
    expect(() => ev("all(5, true)")).toThrow(/needs a list/);
  });
});

const POLICY = {
  default: "deny",
  tools: {
    "pay::payout.create": { sink: "tenant", changeset_only: true, approve_above: { amount: 100 }, money: ["amount"] },
    "pay::payout.cancel": { sink: "tenant" },
    "erp::invoice.mark_paid": { sink: "tenant" },
    "mail::send": { sink: "third_party" },
    "vendors::bank.update": { sink: "tenant" },
  },
  changesets: {
    invoices: {
      operations: ["pay::payout.create", "erp::invoice.mark_paid", "mail::send"],
      forbidden: ["vendors::bank.update"],
      limits: { per_payout: 1000, total: 2500 },
      groups: { payouts: "pay::payout.create", updates: "erp::invoice.mark_paid" },
      rules: { "pay::payout.create": [{ expr: "args.amount <= mandate.per_payout", message: "payout over the per-invoice limit" }] },
      preconditions: { "pay::payout.create": [{ expr: "facts.invoice.status == staged.invoice.status", message: "invoice changed since staging" }] },
      invariants: [
        { name: "total", expr: "sum(payouts, args.amount) <= mandate.total" },
        { name: "no duplicates", expr: "count(payouts) == distinct(payouts, args.invoice)" },
        { name: "paired", expr: "all(payouts, args.invoice in values(updates, args.invoice))" },
      ],
      summary: [
        { label: "Payouts", expr: "sum(payouts, args.amount)", money: true },
        { label: "Count", expr: "count(payouts)" },
      ],
      confirm: "Payouts",
      order: ["pay::payout.create", "erp::invoice.mark_paid", "mail::send"],
      compensate: { "pay::payout.create": { tool: "pay::payout.cancel", args: { id: "result.id", reason: '"rollback"' } } },
    },
  },
};

function compiled(input: unknown = POLICY): CompiledPolicy {
  const r = parsePolicy(input);
  if (!r.ok) throw new Error(JSON.stringify(r.errors));
  return r.policy;
}

describe("change set templates", () => {
  const p = compiled();
  const t = p._changesets.get("invoices")!;
  const op = (n: number, tool: string, args: Record<string, unknown>): StagedOp => ({ n, tool, args, facts: {} });

  it("rejects templates that name unknown or conflicting tools", () => {
    const bad = structuredClone(POLICY) as typeof POLICY & { changesets: { invoices: { operations: string[] } } };
    bad.changesets.invoices.operations.push("ghost::write");
    const r = parsePolicy(bad);
    expect(r.ok).toBe(false);
    const both = structuredClone(POLICY);
    both.changesets.invoices.forbidden = ["mail::send"];
    expect(parsePolicy(both).ok).toBe(false);
  });

  it("mandates can only be tightened", () => {
    expect(resolveMandate(t, { total: 2000 })).toEqual({ per_payout: 1000, total: 2000 });
    expect(() => resolveMandate(t, { total: 9999 })).toThrow(/only be tightened/);
    expect(() => resolveMandate(t, { other: 1 })).toThrow(/unknown limit/);
  });

  it("checks each operation: forbidden, outside the set, per-op rules, preconditions", () => {
    const m = resolveMandate(t);
    expect(checkOperation(t, { tool: "vendors::bank.update", args: {}, facts: {} }, m)?.message).toMatch(/forbidden/);
    expect(checkOperation(t, { tool: "pay::payout.cancel", args: {}, facts: {} }, m)?.message).toMatch(/not part of/);
    expect(checkOperation(t, { tool: "pay::payout.create", args: { amount: 1001 }, facts: {} }, m)?.message).toMatch(/per-invoice/);
    expect(checkOperation(t, { tool: "pay::payout.create", args: { amount: 10 }, facts: {} }, m)).toBeNull();
    const pre = { tool: "pay::payout.create", args: { amount: 10 }, facts: { invoice: { status: "paid" } } };
    expect(checkOperation(t, pre, m, { staged: { invoice: { status: "open" } }, preconditions: true })?.message).toMatch(/changed since staging/);
    expect(checkOperation(t, pre, m, { staged: { invoice: { status: "paid" } }, preconditions: true })).toBeNull();
  });

  it("evaluates invariants and the summary over the whole set", () => {
    const m = resolveMandate(t);
    const good = [op(1, "pay::payout.create", { invoice: "I1", amount: 900 }), op(2, "erp::invoice.mark_paid", { invoice: "I1" })];
    const r = evaluateChangeSet(t, m, good);
    expect(r.violations).toEqual([]);
    expect(r.summary).toEqual([
      { label: "Payouts", value: 900, money: true },
      { label: "Count", value: 1, money: false },
    ]);

    const bad = [
      op(1, "pay::payout.create", { invoice: "I1", amount: 900 }),
      op(2, "pay::payout.create", { invoice: "I1", amount: 900 }),
      op(3, "pay::payout.create", { invoice: "I2", amount: 900 }),
      op(4, "erp::invoice.mark_paid", { invoice: "I1" }),
    ];
    const names = evaluateChangeSet(t, m, bad).violations.map((v) => v.name);
    expect(names).toEqual(["total", "no duplicates", "paired"]);
  });

  it("orders by tool (emails last), checks dependencies, and resolves references", () => {
    const ops = [op(1, "mail::send", { ref: "$ref:2.id" }), op(2, "pay::payout.create", { invoice: "I1", amount: 1 }), op(3, "erp::invoice.mark_paid", { invoice: "I1" })];
    expect(executionOrder(t, ops)).toEqual([2, 3, 1]);
    expect(evaluateChangeSet(t, resolveMandate(t), ops).violations.filter((v) => v.name === "dependencies")).toEqual([]);

    const backwards = [op(1, "pay::payout.create", { invoice: "$ref:2.id", amount: 1 }), op(2, "erp::invoice.mark_paid", { invoice: "I1" })];
    expect(evaluateChangeSet(t, resolveMandate(t), backwards).violations.some((v) => /would run after/.test(v.message))).toBe(true);

    const results = new Map<number, unknown>([[2, { id: "po_9", nested: { x: 1 } }]]);
    expect(resolveRefs({ a: "$ref:2.id", b: ["$ref:2.nested.x"], c: "plain" }, results)).toEqual({ a: "po_9", b: [1], c: "plain" });
    expect(() => resolveRefs("$ref:2.missing", results)).toThrow(/no field/);
    expect(() => resolveRefs("$ref:2.__proto__", results)).toThrow();
  });

  it("computes compensation arguments from the executed call", () => {
    expect(compensationFor(t, "pay::payout.create", { amount: 5 }, { id: "po_1" })).toEqual({ tool: "pay::payout.cancel", args: { id: "po_1", reason: "rollback" } });
    expect(compensationFor(t, "mail::send", {}, {})).toBeNull();
  });
});

describe("engine and change sets", () => {
  const p = compiled();
  it("changeset_only tools can't run as single calls", () => {
    const d = decide(p, { tool: "pay::payout.create", args: { amount: 500 } }, newSession());
    expect(d.verdict).toBe("block");
    expect(d.reasons[0]).toMatch(/only runs inside an approved change set/);
  });
  it("staged calls are reviewed with the set, not one by one", () => {
    const d = decide(p, { tool: "pay::payout.create", args: { amount: 500 } }, newSession(), { inChangeSet: true });
    expect(d.verdict).toBe("allow");
    expect(d.reasons).toContain("reviewed with the change set");
  });
});
