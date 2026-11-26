import type { Decision } from "../src/index";
import { Countersign } from "../src/index";

type Behavior = "allow" | "block" | "approve";

/**
 * An in-memory stand-in for the Countersign HTTP API, handed to the SDK as `fetch`.
 * Rules: per tool, allow / block / approve; `correct` rewrites arguments (canonical args).
 */
export function fakeCountersign(rules: Record<string, Behavior>, correct: (tool: string, args: Record<string, unknown>) => Record<string, unknown> = (_t, a) => a) {
  const decisions = new Map<string, Decision & { tool: string }>();
  const byKey = new Map<string, string>();
  const commits: { id: string; ok: boolean }[] = [];
  const decideCalls: { tool: string; args: Record<string, unknown>; idempotency_key?: string }[] = [];
  let n = 0;

  const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;

    if (url.pathname === "/v1/decide") {
      decideCalls.push({ tool: body.tool, args: body.args, idempotency_key: body.idempotency_key });
      const keyed = body.idempotency_key ? byKey.get(`${body.session}|${body.tool}|${body.idempotency_key}`) : undefined;
      if (keyed) return json(200, decisions.get(keyed));
      const id = `dec_${++n}`;
      const behavior = rules[body.tool] ?? "block";
      const base = { decision_id: id, tool: body.tool, enforced: true, reasons: [] as string[], args: correct(body.tool, body.args), payload_hash: "h", executor: "client" as const };
      const d: Decision & { tool: string } =
        behavior === "allow"
          ? { ...base, verdict: "allow", status: "ready", token: `tok_${id}` }
          : behavior === "approve"
            ? { ...base, verdict: "approve", status: "pending_approval", approval: { url: `http://cs.test/approve/${id}`, approvers: 1, expires_at: Date.now() + 60_000 }, remedy: { action: "wait_for_approval", message: "A manager must approve refunds over $100." } }
            : { ...base, verdict: "block", status: "blocked", reasons: ["refund exceeds the order total"], remedy: { action: "reduce", message: "Refund at most the order total ($120)." } };
      decisions.set(id, d);
      if (body.idempotency_key) byKey.set(`${body.session}|${body.tool}|${body.idempotency_key}`, id);
      return json(200, d);
    }
    const m = url.pathname.match(/^\/v1\/decisions\/([^/]+)(\/commit)?$/);
    if (m) {
      const d = decisions.get(m[1]!);
      if (!d) return json(404, { error: "not found" });
      if (m[2]) {
        commits.push({ id: d.decision_id, ok: body.ok });
        d.status = "executed";
        return json(200, { ok: true });
      }
      return json(200, d);
    }
    return json(404, { error: `no route ${url.pathname}` });
  }) as typeof fetch;

  const cs = new Countersign({ url: "http://cs.test", token: "agent-token", principal: "support-agent", fetch: fetchImpl });
  return {
    cs,
    decisions,
    commits,
    decideCalls,
    /** A person approves on the Countersign page. */
    approve(id: string) {
      const d = decisions.get(id)!;
      d.status = "ready";
      d.token = `tok_${id}`;
      delete d.approval;
    },
  };
}
