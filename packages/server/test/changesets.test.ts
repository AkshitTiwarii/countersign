import { afterAll, describe, expect, it, vi } from "vitest";
import { randomBytes } from "node:crypto";
import { parsePolicy, type CompiledPolicy } from "@countersign/core";
import { Countersign } from "../src/service";
import { configSchema } from "../src/config";
import { PostgresStore, SqliteStore, type Store } from "../src/store";
import { Signer } from "../src/signer";
import { verifyReceipt } from "../src/receipt";

/**
 * Change sets: staged writes, rules over the whole set, one review, ordered commit with
 * compensation, and a signed receipt. Runs on SQLite, and on Postgres when COUNTERSIGN_TEST_PG_URL is set.
 */

const POLICY = {
  default: "deny",
  tools: {
    "pay::payout.create": {
      sink: "tenant",
      changeset_only: true,
      money: ["amount"],
      facts: {
        invoice: { resolver: "invoices.get", with: { id: "args.invoice_id" } },
        vendor: { resolver: "vendors.get", with: { id: "args.vendor" } },
      },
      guards: [
        { expr: 'facts.invoice.status == "approved"', message: "Invoice is not approved for payment" },
        { expr: "facts.vendor.verified == true", message: "Vendor is not verified" },
        { expr: "args.amount == facts.invoice.amount", message: "Amount does not match the invoice" },
      ],
      budgets: [{ field: "amount", limit: 3_000_000, per: "day" }],
    },
    "pay::payout.cancel": { sink: "tenant" },
    "erp::invoice.mark_paid": { sink: "tenant", changeset_only: true },
    "erp::invoice.reopen": { sink: "tenant" },
    "mail::send": { sink: "third_party" },
    "vendors::bank.update": { sink: "tenant" },
  },
  changesets: {
    invoices: {
      operations: ["pay::payout.create", "erp::invoice.mark_paid", "mail::send"],
      forbidden: ["vendors::bank.update"],
      limits: { per_payout: 1_000_000, total: 2_000_000 },
      groups: { payouts: "pay::payout.create", updates: "erp::invoice.mark_paid" },
      rules: { "pay::payout.create": [{ expr: "args.amount <= mandate.per_payout", message: "Payout is over the per-invoice limit" }] },
      preconditions: { "pay::payout.create": [{ expr: "facts.invoice.status == staged.invoice.status", message: "Invoice changed since it was staged" }] },
      invariants: [
        { name: "Total within the mandate", expr: "sum(payouts, args.amount) <= mandate.total" },
        { name: "No invoice paid twice", expr: "count(payouts) == distinct(payouts, args.invoice_id)" },
        { name: "Every payout updates its invoice", expr: "all(payouts, args.invoice_id in values(updates, args.invoice_id))" },
      ],
      summary: [
        { label: "Total payouts", expr: "sum(payouts, args.amount)", money: true },
        { label: "Invoices", expr: "count(payouts)" },
      ],
      confirm: "Total payouts",
      currency: "INR",
      order: ["pay::payout.create", "erp::invoice.mark_paid", "mail::send"],
      compensate: {
        "pay::payout.create": { tool: "pay::payout.cancel", args: { payout_id: "result.id" } },
        "erp::invoice.mark_paid": { tool: "erp::invoice.reopen", args: { invoice_id: "args.invoice_id" } },
      },
    },
  },
};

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

type Sent = { method: string; url: string; body: Record<string, unknown> | null; idem: string | null };

for (const backend of backends) {
  if (backend === "postgres") vi.setConfig({ testTimeout: 180_000, hookTimeout: 180_000 });

  async function setup(over: { onPost?: (url: string, body: Record<string, unknown>) => Response | undefined | Promise<Response | undefined> } = {}) {
    const invoices: Record<string, { amount: number; status: string; vendor: string }> = {
      I1: { amount: 600_000, status: "approved", vendor: "V1" },
      I2: { amount: 300_000, status: "approved", vendor: "V1" },
      I3: { amount: 900_000, status: "approved", vendor: "V2" },
      I4: { amount: 1_500_000, status: "approved", vendor: "V1" },
      I5: { amount: 700_000, status: "approved", vendor: "V1" },
    };
    const vendors: Record<string, { verified: boolean }> = { V1: { verified: true }, V2: { verified: false } };
    const sent: Sent[] = [];
    let payoutSeq = 0;
    const clock = { now: Date.parse("2026-11-26T10:00:00Z") };
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const u = String(url);
      const method = init?.method ?? "GET";
      if (method === "GET") {
        const id = decodeURIComponent(u.split("/").pop()!);
        if (u.includes("/invoices/")) return Response.json({ id, ...invoices[id] });
        if (u.includes("/vendors/")) return Response.json({ id, ...vendors[id] });
      }
      const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : null;
      sent.push({ method, url: u, body, idem: new Headers(init?.headers).get("idempotency-key") });
      const custom = await over.onPost?.(u, body ?? {});
      if (custom) return custom;
      if (u.endsWith("/payouts")) return Response.json({ id: `po_${++payoutSeq}` });
      return Response.json({ ok: true });
    }) as typeof fetch;

    const parsed = parsePolicy(POLICY);
    if (!parsed.ok) throw new Error(JSON.stringify(parsed.errors));
    const store = backend === "sqlite" ? new SqliteStore(":memory:") : await PostgresStore.connect(PG_URL!, `cs_test_${randomBytes(5).toString("hex")}`);
    opened.push(store);
    const signer = Signer.load({});
    const cs = await Countersign.create({
      config: configSchema.parse({
        server: { db: ":memory:", public_url: "https://cs.test" },
        resolvers: { "invoices.get": { url: "http://erp.test/invoices/{id}" }, "vendors.get": { url: "http://erp.test/vendors/{id}" } },
        execute: {
          "pay::payout.create": { method: "POST", url: "http://pay.test/payouts", headers: { Authorization: "Bearer ${PAY_KEY}" } },
          "pay::payout.cancel": { method: "POST", url: "http://pay.test/payouts/cancel" },
          "erp::invoice.mark_paid": { method: "POST", url: "http://erp.test/invoices/mark_paid" },
          "erp::invoice.reopen": { method: "POST", url: "http://erp.test/invoices/reopen" },
          "mail::send": { method: "POST", url: "http://mail.test/send" },
          "vendors::bank.update": { method: "POST", url: "http://erp.test/vendors/bank" },
        },
      }),
      policy: parsed.policy as CompiledPolicy,
      policyHash: "test-policy",
      hmacKey: "test-hmac-key-0123456789",
      env: { PAY_KEY: "sk_live_secret" },
      fetchImpl,
      now: () => clock.now,
      store,
      signer,
      serverName: "test-server",
    });
    const open = (limits?: Record<string, number>) => cs.openChangeSet({ template: "invoices", session: `run-${randomBytes(3).toString("hex")}`, principal: "finance-agent", purpose: "Pay approved supplier invoices", limits });
    const writes = () => sent.filter((s) => s.method !== "GET");
    return { cs, sent, writes, invoices, vendors, clock, signer, open };
  }

  /** Stage a payout, its invoice update and its email. */
  async function stageInvoice(cs: Countersign, id: string, invoice: string, amount: number, vendor = "V1") {
    const p = await cs.stage(id, { tool: "pay::payout.create", args: { invoice_id: invoice, vendor, amount } });
    const u = await cs.stage(id, { tool: "erp::invoice.mark_paid", args: { invoice_id: invoice } });
    const m = await cs.stage(id, { tool: "mail::send", args: { to: `${vendor}@vendors.test`, payout: `${p.ref}.id` } });
    return { p, u, m };
  }

  describe(`[${backend}] change sets: staging`, () => {
    it("stages writes without running them, and shows a live preview", async () => {
      const { cs, writes, open } = await setup();
      const set = await open();
      const { p, m } = await stageInvoice(cs, set.id, "I1", 600_000);
      expect(p.status).toBe("staged");
      expect(p.note).toMatch(/not executed/);
      expect(m.preview.summary[0]).toEqual({ label: "Total payouts", value: 600_000, money: true });
      expect(writes()).toEqual([]);
      const v = await cs.changeSetView(set.id);
      expect(v.ops).toHaveLength(3);
      expect(v.production_writes).toBe(0);
    });

    it("records forbidden, unverified and over-limit attempts as exceptions, not operations", async () => {
      const { cs, writes, open } = await setup();
      const set = await open();
      const bank = await cs.stage(set.id, { tool: "vendors::bank.update", args: { vendor: "V1", iban: "XX00" } });
      expect(bank.status).toBe("blocked");
      expect(bank.reasons[0]).toMatch(/forbidden/);
      const unverified = await cs.stage(set.id, { tool: "pay::payout.create", args: { invoice_id: "I3", vendor: "V2", amount: 900_000 } });
      expect(unverified.reasons[0]).toBe("Vendor is not verified");
      const over = await cs.stage(set.id, { tool: "pay::payout.create", args: { invoice_id: "I4", vendor: "V1", amount: 1_500_000 } });
      expect(over.reasons[0]).toBe("Payout is over the per-invoice limit");
      const wrongAmount = await cs.stage(set.id, { tool: "pay::payout.create", args: { invoice_id: "I1", vendor: "V1", amount: 1 } });
      expect(wrongAmount.reasons[0]).toBe("Amount does not match the invoice");
      const v = await cs.changeSetView(set.id);
      expect(v.exceptions.map((e) => e.n)).toEqual([1, 2, 3, 4]);
      expect(v.ops).toEqual([]);
      expect(writes()).toEqual([]);
    });

    it("tools marked changeset_only can't be called on their own", async () => {
      const { cs } = await setup();
      const d = await cs.decide({ session: "s", principal: "finance-agent", tool: "pay::payout.create", args: { invoice_id: "I1", vendor: "V1", amount: 600_000 } });
      expect(d.status).toBe("blocked");
      expect(d.reasons[0]).toMatch(/only runs inside an approved change set/);
    });

    it("a mandate can be tightened but never loosened", async () => {
      const { open } = await setup();
      await expect(open({ total: 9_000_000 })).rejects.toThrow(/only be tightened/);
      const tight = await open({ total: 500_000 });
      expect(tight.mandate).toEqual({ per_payout: 1_000_000, total: 500_000 });
    });

    it("reserves budget when staged, and gives it back when removed or rejected", async () => {
      const { cs, open } = await setup();
      const set = await open();
      const { p } = await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I2", 300_000);
      expect(await cs.store.totalUsed()).toBe(900_000);
      await cs.removeOp(set.id, p.op, "agent");
      expect(await cs.store.totalUsed()).toBe(300_000);
      await cs.rejectChangeSet(set.id, "priya@acme.test", "not today");
      expect(await cs.store.totalUsed()).toBe(0);
      expect((await cs.changeSetView(set.id)).status).toBe("rejected");
    });

    it("expires unreviewed sets and releases their budget", async () => {
      const { cs, clock, open } = await setup();
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await cs.submit(set.id);
      clock.now += 61 * 60_000;
      expect((await cs.changeSetView(set.id)).status).toBe("expired");
      expect(await cs.store.totalUsed()).toBe(0);
      await expect(cs.approveChangeSet(set.id, "priya@acme.test", "6000.00")).rejects.toThrow(/expired/);
    });
  });

  describe(`[${backend}] change sets: rules over the whole set`, () => {
    it("blocks submission when a rule fails, and lets the agent fix it", async () => {
      const { cs, open } = await setup();
      const set = await open();
      await cs.stage(set.id, { tool: "pay::payout.create", args: { invoice_id: "I1", vendor: "V1", amount: 600_000 } });
      const bad = await cs.submit(set.id);
      expect(bad.status).toBe("invalid");
      expect(bad.violations.map((v) => v.name)).toEqual(["Every payout updates its invoice"]);
      await expect(cs.approveChangeSet(set.id, "priya@acme.test", "6000.00")).rejects.toThrow(/invalid/);
      await cs.stage(set.id, { tool: "erp::invoice.mark_paid", args: { invoice_id: "I1" } });
      expect((await cs.submit(set.id)).status).toBe("awaiting_review");
    });

    it("catches a duplicate payment and a total over the mandate", async () => {
      const { cs, open } = await setup();
      const set = await open({ total: 1_000_000 });
      await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I1", 600_000);
      const v = await cs.submit(set.id);
      expect(v.violations.map((x) => x.name).sort()).toEqual(["No invoice paid twice", "Total within the mandate"]);
    });
  });

  describe(`[${backend}] change sets: review and commit`, () => {
    it("one person approves the outcome by typing the total; then it runs in order with results passed along", async () => {
      const { cs, writes, open } = await setup();
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I2", 300_000);
      const sub = await cs.submit(set.id);
      expect(sub.status).toBe("awaiting_review");
      expect(sub.review_url).toMatch(/^https:\/\/cs\.test\/changesets\//);
      expect(sub.order).toEqual([1, 4, 2, 5, 3, 6]); // payouts, then invoice updates, then emails

      await expect(cs.approveChangeSet(set.id, "finance-agent", "9000.00")).rejects.toThrow(/requester cannot approve/);
      await expect(cs.approveChangeSet(set.id, "priya@acme.test", "90000")).rejects.toThrow(/exact total payouts/);
      expect(writes()).toEqual([]);

      await cs.approveChangeSet(set.id, "priya@acme.test", "₹9,000.00");
      const done = await cs.settled(set.id);
      expect(done.status).toBe("committed");
      expect(writes().map((w) => w.url)).toEqual([
        "http://pay.test/payouts",
        "http://pay.test/payouts",
        "http://erp.test/invoices/mark_paid",
        "http://erp.test/invoices/mark_paid",
        "http://mail.test/send",
        "http://mail.test/send",
      ]);
      // "$ref:1.id" became the real payout id; each write carries its decision id as the idempotency key.
      expect(writes()[4]!.body).toEqual({ to: "V1@vendors.test", payout: "po_1" });
      expect(writes()[5]!.body).toEqual({ to: "V1@vendors.test", payout: "po_2" });
      expect(new Set(writes().map((w) => w.idem)).size).toBe(6);
      expect(done.production_writes).toBe(6);
      expect(await cs.store.totalUsed()).toBe(900_000);
    });

    it("stops and reverses everything when an invoice changes after staging; no emails go out", async () => {
      const { cs, writes, invoices, open } = await setup();
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I2", 300_000);
      await cs.submit(set.id);
      invoices.I2!.status = "paid"; // someone paid it by hand in the ERP
      await cs.approveChangeSet(set.id, "priya@acme.test", "9000");
      const v = await cs.settled(set.id);
      expect(v.status).toBe("compensated");
      expect(v.error).toMatch(/operation 4/);
      expect(writes().map((w) => w.url)).toEqual(["http://pay.test/payouts", "http://pay.test/payouts/cancel"]);
      expect(writes()[1]!.body).toEqual({ payout_id: "po_1" });
      expect(v.ops.find((o) => o.n === 1)!.status).toBe("compensated");
      expect(v.ops.filter((o) => o.status === "skipped").map((o) => o.n).sort()).toEqual([2, 3, 4, 5, 6]);
      expect(await cs.store.totalUsed()).toBe(0);
    });

    it("an unknown upstream outcome is never guessed: it needs a person", async () => {
      const { cs, open } = await setup({
        onPost: (url, body) => {
          if (url.endsWith("/payouts") && body.invoice_id === "I2") throw Object.assign(new Error("timed out"), { name: "TimeoutError" });
          return undefined;
        },
      });
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I2", 300_000);
      await cs.submit(set.id);
      await cs.approveChangeSet(set.id, "priya@acme.test", "9000.00");
      const v = await cs.settled(set.id);
      expect(v.status).toBe("needs_reconciliation");
      expect(v.ops.find((o) => o.n === 4)!.status).toBe("execution_unknown");
      expect(v.ops.find((o) => o.n === 1)!.status).toBe("compensated");
      expect(await cs.store.totalUsed()).toBe(300_000); // the unknown payout's money stays held
    });

    it("the kill switch stops a commit part way", async () => {
      const { cs, writes, open } = await setup({
        onPost: async (url) => {
          if (url.endsWith("/payouts") && !killed) {
            killed = true;
            await cs.setKillSwitch({ all: true, tools: [] }, "oncall");
          }
          return undefined;
        },
      });
      let killed = false;
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await stageInvoice(cs, set.id, "I2", 300_000);
      await cs.submit(set.id);
      await cs.approveChangeSet(set.id, "priya@acme.test", "9000.00");
      const v = await cs.settled(set.id);
      expect(v.error).toMatch(/kill switch/);
      expect(writes().filter((w) => w.url.endsWith("/payouts"))).toHaveLength(1);
    });

    it("issues a signed receipt that anyone can verify, and tampering breaks it", async () => {
      const { cs, signer, open } = await setup();
      const set = await open();
      await stageInvoice(cs, set.id, "I1", 600_000);
      await cs.stage(set.id, { tool: "vendors::bank.update", args: { vendor: "V1", iban: "XX00" } });
      await cs.submit(set.id);
      await expect(cs.receipt(set.id)).rejects.toThrow(/issued when it finishes/);
      await cs.approveChangeSet(set.id, "priya@acme.test", "6000.00");
      await cs.settled(set.id);
      const r = await cs.receipt(set.id);
      expect(r.receipt.status).toBe("committed");
      expect(r.receipt.approvals.map((a) => a.approver)).toEqual(["priya@acme.test"]);
      expect(r.receipt.ops.map((o) => o.status)).toEqual(["executed", "executed", "executed", "blocked"]);
      expect(r.receipt.ops[3]!.reasons?.[0]).toMatch(/forbidden/);
      expect(JSON.stringify(r)).not.toContain("V1@vendors.test"); // hashes, not payloads
      expect(verifyReceipt(r, signer.publicKeyRaw)).toEqual({ ok: true, trusted: true });

      const forged = structuredClone(r);
      forged.receipt.status = "committed";
      forged.receipt.ops[0]!.status = "compensated";
      expect(verifyReceipt(forged).ok).toBe(false);
      expect(verifyReceipt(r, Signer.load({}).publicKeyRaw).reason).toMatch(/different key/);
      expect((await cs.verify()).ok).toBe(true);
    });

    it("a staged operation can't be executed on its own with a token", async () => {
      const { cs, open } = await setup();
      const set = await open();
      const { p } = await stageInvoice(cs, set.id, "I1", 600_000);
      await expect(cs.execute(p.decision_id, "x")).rejects.toThrow(/belongs to a change set/);
    });
  });
}
