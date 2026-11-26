import { afterAll, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { parsePolicy, type CompiledPolicy } from "@countersign/core";
import { Countersign, CountersignError } from "../src/service";
import { strictJson } from "../src/http";
import { replay } from "../src/replay";
import { configSchema } from "../src/config";
import { PostgresStore, SqliteStore, type Store } from "../src/store";
import { Signer } from "../src/signer";

/**
 * Countersign's security invariants, tested against the real service.
 * Runs against SQLite always, and against Postgres when COUNTERSIGN_TEST_PG_URL is set
 * (each test gets its own schema, dropped afterwards). Numbers refer to docs/product-plan.md §4.
 */

const POLICY = {
  default: "deny",
  allow: ["support::tickets.read"],
  labels: { "support::tickets.read": ["untrusted_input"] },
  block_outbound_when: ["untrusted_input", "customer_pii"],
  tools: {
    "crm::customers.export": { sink: "internal", labels: ["customer_pii"] },
    "email::send": { sink: "third_party" },
    "payments::refund.create": {
      sink: "tenant",
      facts: { order: { resolver: "orders.get", with: { id: "args.order_id" } } },
      guards: [{ expr: "args.amount <= facts.order.paid - facts.order.refunded", message: "Refund is more than the customer paid" }],
      max: { amount: 50000 },
      budgets: [{ field: "amount", limit: 1000, per: "day", key: ["args.customer"] }],
      approve_above: { amount: 500 },
    },
    "invoices::create": { sink: "tenant", recompute: { total: "sum(args.items, price * qty) * 105 / 100" } },
  },
};

const ORDERS: Record<string, { paid: number; refunded: number; email?: string }> = { "A-1": { paid: 100000, refunded: 0 } };

const PG_URL = process.env.COUNTERSIGN_TEST_PG_URL;
const backends: ("sqlite" | "postgres")[] = PG_URL ? ["sqlite", "postgres"] : ["sqlite"];
const opened: Store[] = [];
afterAll(async () => {
  await Promise.all(
    opened.map(async (s) => {
      if (s instanceof PostgresStore) await s.dropSchema().catch(() => {});
      await s.close().catch(() => {});
    }),
  );
}, 180_000);

async function newStore(backend: "sqlite" | "postgres"): Promise<Store> {
  const s = backend === "sqlite" ? new SqliteStore(":memory:") : await PostgresStore.connect(PG_URL!, `cs_test_${randomBytes(5).toString("hex")}`);
  opened.push(s);
  return s;
}

type MakeOpts = { failFacts?: boolean; now?: () => number; store?: Store; execute?: Record<string, unknown>; fetchImpl?: typeof fetch; signer?: Signer };

for (const backend of backends) {
  // Remote Postgres (e.g. Neon) adds network round trips to every query; give it time.
  if (backend === "postgres") vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });
  const make = async (over: Record<string, unknown> = {}, opts: MakeOpts = {}) => {
    const parsed = parsePolicy({ ...POLICY, ...over });
    if (!parsed.ok) throw new Error(JSON.stringify(parsed.errors));
    const config = configSchema.parse({
      server: { db: ":memory:" },
      resolvers: { "orders.get": { url: "http://payments.test/orders/{id}" } },
      execute: opts.execute ?? { "payments::refund.create": { method: "POST", url: "http://payments.test/refunds", headers: { Authorization: "Bearer ${PAY_KEY}" } } },
    });
    const sent: { url: string; body: unknown; auth: string | null }[] = [];
    const fetchImpl =
      opts.fetchImpl ??
      ((async (url: string, init?: RequestInit) => {
        if (opts.failFacts) throw new Error("connection refused");
        const u = String(url);
        if (u.includes("/orders/")) {
          const id = decodeURIComponent(u.split("/orders/")[1]!);
          return new Response(JSON.stringify({ id, ...ORDERS[id] }), { status: 200 });
        }
        sent.push({ url: u, body: JSON.parse(String(init?.body ?? "null")), auth: new Headers(init?.headers).get("authorization") });
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }) as typeof fetch);
    const cs = await Countersign.create({
      config,
      policy: parsed.policy as CompiledPolicy,
      policyHash: "test-policy",
      hmacKey: "test-hmac-key-0123456789",
      env: { PAY_KEY: "sk_live_secret" },
      fetchImpl,
      now: opts.now,
      store: opts.store ?? (await newStore(backend)),
      signer: opts.signer,
      serverName: "test-server",
    });
    return { cs, sent };
  };
  const used = (cs: Countersign) => cs.store.totalUsed();
  const refund = (amount: number, extra: Record<string, unknown> = {}) => ({
    session: "s1",
    principal: "support-agent",
    tool: "payments::refund.create",
    args: { order_id: "A-1", customer: "cus_1", amount, ...extra },
  });

  describe(`[${backend}] budget soundness (invariant 8)`, () => {
    it("never exceeds a cap under concurrent requests", async () => {
      const { cs } = await make();
      const results = await Promise.all(Array.from({ length: 40 }, (_, i) => cs.decide({ ...refund(100), session: `s${i}` })));
      expect(results.filter((r) => r.status === "ready").length).toBe(10);
      expect(await used(cs)).toBe(1000);
    });

    it("keys budgets on the customer, so splitting across sessions doesn't help", async () => {
      const { cs } = await make();
      expect((await cs.decide({ ...refund(400), session: "a" })).status).toBe("ready");
      expect((await cs.decide({ ...refund(400), session: "b" })).status).toBe("ready");
      const third = await cs.decide({ ...refund(400), session: "c" });
      expect(third.status).toBe("blocked");
      expect(third.remedy?.action).toBe("reduce");
    });

    it("releases a reservation when the call fails", async () => {
      const { cs } = await make();
      const d = await cs.decide(refund(400));
      await cs.commit(d.decision_id, d.token!, false);
      expect(await used(cs)).toBe(0);
    });
  });

  describe(`[${backend}] approval binding (invariant 4)`, () => {
    it("requires the exact typed value, a different person, and runs once", async () => {
      const { cs, sent } = await make();
      const d = await cs.decide(refund(800));
      expect(d.status).toBe("pending_approval");
      expect(d.token).toBeUndefined();
      await expect(cs.approve(d.decision_id, "support-agent", "800")).rejects.toThrow(/requester cannot approve/);
      await expect(cs.approve(d.decision_id, "priya", "80")).rejects.toThrow(/exact amount/);
      await cs.approve(d.decision_id, "priya", "800");
      const ready = await cs.get(d.decision_id);
      expect(ready.status).toBe("ready");
      const r = await cs.execute(d.decision_id, ready.token!);
      expect(r.decision.status).toBe("executed");
      expect(sent).toHaveLength(1);
      expect(sent[0]!.body).toEqual({ amount: 800, customer: "cus_1", order_id: "A-1" });
      expect(sent[0]!.auth).toBe("Bearer sk_live_secret");
      await expect(cs.execute(d.decision_id, ready.token!)).rejects.toThrow(/executed/);
    });

    it("rejects a token from another decision", async () => {
      const { cs } = await make();
      const a = await cs.decide(refund(100));
      const b = await cs.decide(refund(100));
      await expect(cs.commit(b.decision_id, a.token!, true)).rejects.toThrow(CountersignError);
    });

    it("expires unapproved requests and releases their budget", async () => {
      let t = Date.parse("2026-11-26T10:00:00Z");
      const { cs } = await make({}, { now: () => t });
      const d = await cs.decide(refund(800));
      t += 31 * 60_000;
      expect((await cs.get(d.decision_id)).status).toBe("expired");
      expect(await used(cs)).toBe(0);
    });

    it("requires two different people when two_person is set", async () => {
      const { cs } = await make({ tools: { ...POLICY.tools, "payments::refund.create": { ...POLICY.tools["payments::refund.create"], two_person: true } } });
      const d = await cs.decide(refund(800));
      await cs.approve(d.decision_id, "priya", "800");
      expect((await cs.get(d.decision_id)).status).toBe("pending_approval");
      await expect(cs.approve(d.decision_id, "PRIYA", "800")).rejects.toThrow(/already approved/);
      await cs.approve(d.decision_id, "sam", "800");
      expect((await cs.get(d.decision_id)).status).toBe("ready");
    });

    it("money approvals: approvers type the normal amount and it must match to the cent", async () => {
      const { cs } = await make({ tools: { ...POLICY.tools, "payments::refund.create": { ...POLICY.tools["payments::refund.create"], money: ["amount"] } } });
      const d = await cs.decide(refund(800));
      await expect(cs.approve(d.decision_id, "priya", "800")).rejects.toThrow(/exact amount/);
      await expect(cs.approve(d.decision_id, "priya", "8.001")).rejects.toThrow(/exact amount/);
      await cs.approve(d.decision_id, "priya", "$8.00");
      expect((await cs.get(d.decision_id)).status).toBe("ready");
    });
  });

  describe(`[${backend}] data flow (invariants 2, 3)`, () => {
    it("blocks outbound calls after untrusted input plus customer data, but not before", async () => {
      const { cs } = await make();
      const s = { session: "flow", principal: "agent" };
      expect((await cs.decide({ ...s, tool: "email::send", args: { to: "x@vendor.io" } })).status).toBe("ready");
      const t = await cs.decide({ ...s, tool: "support::tickets.read", args: { id: 1 } });
      await cs.commit(t.decision_id, t.token!, true);
      const e = await cs.decide({ ...s, tool: "crm::customers.export", args: {} });
      await cs.commit(e.decision_id, e.token!, true);
      const out = await cs.decide({ ...s, tool: "email::send", args: { to: "x@vendor.io" } });
      expect(out.status).toBe("blocked");
      expect(out.remedy?.action).toBe("ask_user");
      expect((await cs.decide({ session: "other", principal: "agent", tool: "email::send", args: { to: "x@vendor.io" } })).status).toBe("ready");
    });

    it("only labels the session once the read actually executed", async () => {
      const { cs } = await make();
      const t = await cs.decide({ session: "flow2", principal: "agent", tool: "support::tickets.read", args: { id: 1 } });
      await cs.commit(t.decision_id, t.token!, false);
      expect((await cs.store.session("flow2")).labels).toEqual([]);
    });

    it("destination-scoped egress: a tainted session may still reply to the verified customer only", async () => {
      ORDERS["A-9"] = { paid: 1, refunded: 0, email: "priya@customer.com" };
      const { cs } = await make({
        tools: {
          ...POLICY.tools,
          "email::send": { sink: "third_party", facts: { order: { resolver: "orders.get", with: { id: "args.order_id" } } }, tainted_allow_if: "args.to == facts.order.email" },
        },
      });
      const s = { session: "dse", principal: "agent" };
      for (const tool of ["support::tickets.read", "crm::customers.export"]) {
        const d = await cs.decide({ ...s, tool, args: {} });
        await cs.commit(d.decision_id, d.token!, true);
      }
      expect((await cs.decide({ ...s, tool: "email::send", args: { order_id: "A-9", to: "priya@customer.com" } })).status).toBe("ready");
      expect((await cs.decide({ ...s, tool: "email::send", args: { order_id: "A-9", to: "attacker@evil.io" } })).status).toBe("blocked");
    });
  });

  describe(`[${backend}] business rules, parsing and operations`, () => {
    it("blocks a refund larger than what was paid, using the real order", async () => {
      ORDERS["A-2"] = { paid: 12000, refunded: 0 };
      const { cs } = await make({ tools: { ...POLICY.tools, "payments::refund.create": { ...POLICY.tools["payments::refund.create"], budgets: [], approve_above: { amount: 100000 } } } });
      const d = await cs.decide({ ...refund(48000), args: { order_id: "A-2", customer: "c", amount: 48000 } });
      expect(d.status).toBe("blocked");
      expect(d.reasons.at(-1)).toMatch(/more than the customer paid/);
      expect((await cs.decide({ ...refund(12000), args: { order_id: "A-2", customer: "c", amount: 12000 } })).status).toBe("ready");
    });

    it("recomputes model maths before anything runs", async () => {
      const { cs } = await make();
      const d = await cs.decide({ session: "s", principal: "a", tool: "invoices::create", args: { items: [{ price: 590, qty: 2 }], total: 1180 } });
      expect(d.verdict).toBe("override");
      expect(d.args.total).toBe(1239);
    });

    it("fails closed when the facts can't be loaded (invariant 9)", async () => {
      const { cs } = await make({}, { failFacts: true });
      const d = await cs.decide(refund(100));
      expect(d.status).toBe("blocked");
      expect(d.remedy?.action).toBe("retry_later");
    });

    it("rejects hidden or reordering characters in any argument (invariant 5)", async () => {
      const { cs } = await make();
      const d = await cs.decide({ session: "s", principal: "a", tool: "email::send", args: { to: "ops@acme.com‮moc.live" } });
      expect(d.status).toBe("blocked");
      expect(d.reasons[0]).toMatch(/hidden characters/);
    });

    it("kill switch stops everything immediately", async () => {
      const { cs } = await make();
      await cs.setKillSwitch({ all: true, tools: [] }, "oncall");
      const d = await cs.decide({ session: "s", principal: "a", tool: "support::tickets.read", args: {} });
      expect(d.status).toBe("blocked");
      expect(d.remedy?.action).toBe("stop");
      await cs.setKillSwitch({ all: false, tools: [] }, "oncall");
      expect((await cs.decide({ session: "s", principal: "a", tool: "support::tickets.read", args: {} })).status).toBe("ready");
    });

    it("shadow mode records the real verdict but lets the call through", async () => {
      const { cs } = await make();
      await cs.setMode("shadow", "admin");
      const d = await cs.decide({ session: "s", principal: "a", tool: "shell::exec", args: {} });
      expect(d.verdict).toBe("block");
      expect(d.enforced).toBe(false);
      expect(d.status).toBe("ready");
    });

    it("is deterministic (invariant 12)", async () => {
      const t = Date.parse("2026-11-26T10:00:00Z");
      const a = await make({}, { now: () => t });
      const b = await make({}, { now: () => t });
      const da = await a.cs.decide(refund(300));
      const db = await b.cs.decide(refund(300));
      expect(da.verdict).toBe(db.verdict);
      expect(da.payload_hash).toBe(db.payload_hash);
      expect(da.reasons).toEqual(db.reasons);
    });

    it("idempotency: a retried call returns the original decision and can't run twice", async () => {
      const { cs } = await make();
      const a = await cs.decide({ ...refund(100), idempotency_key: "refund-A-1-try" });
      const b = await cs.decide({ ...refund(100), idempotency_key: "refund-A-1-try" });
      expect(b.decision_id).toBe(a.decision_id);
      expect(await used(cs)).toBe(100);
      await expect(cs.decide({ ...refund(999), idempotency_key: "refund-A-1-try" })).rejects.toThrow(/different arguments/);
    });

    it("holds the money when the upstream times out instead of releasing it", async () => {
      const slow = (async (url: string, init?: RequestInit) => {
        if (String(url).includes("/orders/")) return new Response(JSON.stringify({ paid: 100000, refunded: 0 }));
        return await new Promise<Response>((_, reject) => init?.signal?.addEventListener("abort", () => reject(Object.assign(new Error("aborted"), { name: "AbortError" }))));
      }) as typeof fetch;
      const { cs } = await make({}, { fetchImpl: slow, execute: { "payments::refund.create": { method: "POST", url: "http://payments.test/refunds", timeout_ms: 50 } } });
      const d = await cs.decide(refund(100));
      await expect(cs.execute(d.decision_id, d.token!)).rejects.toThrow(/outcome unknown/);
      expect((await cs.get(d.decision_id)).status).toBe("execution_unknown");
      expect(await used(cs)).toBe(100);
      const kinds = (await cs.store.auditRows()).map((r) => r.kind);
      expect(kinds.indexOf("execution_started")).toBeGreaterThan(-1);
      expect(kinds.indexOf("execution_started")).toBeLessThan(kinds.indexOf("execution_unknown"));
    });
  });

  describe(`[${backend}] audit and signed checkpoints (invariant 10)`, () => {
    it("verifies, and detects any edited record", async () => {
      const { cs } = await make();
      for (let i = 0; i < 5; i++) await cs.decide(refund(100));
      expect((await cs.verify()).ok).toBe(true);
      await cs.store.query("UPDATE audit SET data_json = replace(data_json, '\"allow\"', '\"block\"') WHERE seq = 3");
      const v = await cs.verify();
      expect(v.ok).toBe(false);
      expect(v.brokenAt).toBe(3);
    });

    it("detects a deleted record", async () => {
      const { cs } = await make();
      for (let i = 0; i < 4; i++) await cs.decide(refund(100));
      await cs.store.query("DELETE FROM audit WHERE seq = 2");
      expect((await cs.verify()).ok).toBe(false);
    });

    it("signed checkpoints catch a full rewrite and truncation of the chain", async () => {
      const signer = Signer.load({});
      const { cs } = await make({}, { signer });
      for (let i = 0; i < 3; i++) await cs.decide(refund(100));
      const cp = await cs.checkpoint();
      expect(cp?.seq).toBeGreaterThan(0);
      expect((await cs.verify()).ok).toBe(true);
      // An attacker with database access truncates the tail and recomputes a "valid" chain.
      await cs.store.query("DELETE FROM audit WHERE seq >= ?", [cp!.seq]);
      const v = await cs.verify();
      expect(v.ok).toBe(false);
      expect(v.reason).toMatch(/checkpoint/);
    });

    it("rejects a checkpoint whose signature was forged", async () => {
      const signer = Signer.load({});
      const { cs } = await make({}, { signer });
      await cs.decide(refund(100));
      const cp = (await cs.checkpoint())!;
      await cs.store.query("UPDATE checkpoints SET signature = ? WHERE seq = ?", [Buffer.alloc(64).toString("base64"), cp.seq]);
      expect((await cs.verify()).reason).toMatch(/invalid signature/);
    });

    it("can be checked against an external anchor", async () => {
      const signer = Signer.load({});
      const { cs } = await make({}, { signer });
      await cs.decide(refund(100));
      await cs.checkpoint();
      expect((await cs.verify(async () => true)).ok).toBe(true);
      expect((await cs.verify(async () => false)).reason).toMatch(/externally anchored/);
    });
  });

  describe(`[${backend}] replay`, () => {
    it("reports what a stricter policy would change", async () => {
      const { cs } = await make();
      for (let i = 0; i < 3; i++) await cs.decide({ ...refund(300), session: `r${i}`, args: { order_id: "A-1", customer: `c${i}`, amount: 300 } });
      const stricter = parsePolicy({ ...POLICY, tools: { ...POLICY.tools, "payments::refund.create": { ...POLICY.tools["payments::refund.create"], approve_above: { amount: 200 } } } });
      if (!stricter.ok) throw new Error("bad policy");
      const r = await replay(cs.store, stricter.policy, 0);
      expect(r.total).toBe(3);
      expect(r.transitions["allow → approve"]).toBe(3);
    });
  });
}

describe("multiple servers sharing Postgres", () => {
  it.runIf(Boolean(PG_URL))("two replicas can't overspend a shared budget or fork the audit chain", { timeout: 300_000 }, async () => {
    const store = await newStore("postgres");
    const second = await PostgresStore.connect(PG_URL!, (store as unknown as { schema: string }).schema);
    opened.push(second);
    const mk = async (s: Store) => {
      const parsed = parsePolicy(POLICY);
      if (!parsed.ok) throw new Error("bad");
      return Countersign.create({
        config: configSchema.parse({ server: { db: ":memory:" }, resolvers: { "orders.get": { url: "http://x/orders/{id}" } } }),
        policy: parsed.policy,
        policyHash: "p",
        hmacKey: "test-hmac-key-0123456789",
        store: s,
        fetchImpl: (async () => new Response(JSON.stringify({ paid: 100000, refunded: 0 }))) as unknown as typeof fetch,
      });
    };
    const [a, b] = [await mk(store), await mk(second)];
    const calls = Array.from({ length: 30 }, (_, i) => (i % 2 ? a : b).decide({ session: `p${i}`, principal: "agent", tool: "payments::refund.create", args: { order_id: "A-1", customer: "shared", amount: 100 } }));
    const results = await Promise.all(calls);
    expect(results.filter((r) => r.status === "ready").length).toBe(10);
    expect(await store.totalUsed()).toBe(1000);
    expect((await a.verify()).ok).toBe(true);
  });
});

describe("strict JSON", () => {
  it("rejects duplicate keys", () => {
    expect(() => strictJson('{"amount": 1, "amount": 9999}')).toThrow(/duplicate/);
    expect(() => strictJson('{"a": {"b": 1, "c": [{"b": 2}]}}')).not.toThrow();
    expect(() => strictJson('{"a": "x\\"y", "b": {"a": 1}}')).not.toThrow();
  });
});
