import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { timingSafeEqual, createHash } from "node:crypto";
import { z } from "zod";
import { approvalPage } from "./approval-page";
import { changeSetPage } from "./changeset-page";
import { Countersign, CountersignError } from "./service";
import type { SlackApprovals } from "./slack";

const decideBody = z
  .object({
    session: z.string().min(1).max(200),
    principal: z.string().min(1).max(200),
    tool: z.string().min(1).max(200),
    args: z.record(z.string(), z.unknown()),
    model: z.string().max(200).optional(),
    rationale: z.string().max(2000).optional(),
    idempotency_key: z.string().min(1).max(200).optional(),
  })
  .strict();

const openBody = z
  .object({
    template: z.string().min(1).max(64),
    session: z.string().min(1).max(200),
    principal: z.string().min(1).max(200),
    purpose: z.string().max(500).optional(),
    limits: z.record(z.string(), z.number().finite()).optional(),
  })
  .strict();

const stageBody = z
  .object({
    tool: z.string().min(1).max(200),
    args: z.record(z.string(), z.unknown()),
    model: z.string().max(200).optional(),
    rationale: z.string().max(2000).optional(),
    idempotency_key: z.string().min(1).max(200).optional(),
  })
  .strict();

const MAX_BODY = 256 * 1024;

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > MAX_BODY) {
        reject(new CountersignError(413, "body too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

/** JSON.parse that also rejects duplicate keys (a classic parser-differential trick). */
export function strictJson(text: string): unknown {
  const value = JSON.parse(text);
  const stack: { obj: boolean; keys: Set<string>; expectKey: boolean }[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      let raw = "";
      while (j < text.length && text[j] !== '"') {
        if (text[j] === "\\") {
          raw += text[j]! + text[j + 1]!;
          j += 2;
        } else raw += text[j++];
      }
      const top = stack[stack.length - 1];
      if (top?.obj && top.expectKey) {
        const key = JSON.parse(`"${raw}"`) as string;
        if (top.keys.has(key)) throw new CountersignError(400, "duplicate keys in JSON body");
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    } else if (c === "{") stack.push({ obj: true, keys: new Set(), expectKey: true });
    else if (c === "[") stack.push({ obj: false, keys: new Set(), expectKey: false });
    else if (c === "}" || c === "]") stack.pop();
    else if (c === ",") {
      const top = stack[stack.length - 1];
      if (top?.obj) top.expectKey = true;
    }
  }
  return value;
}

function send(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}) {
  const isHtml = typeof body === "string";
  res.writeHead(status, {
    "content-type": isHtml ? "text/html; charset=utf-8" : "application/json",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    ...(isHtml ? { "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'" } : {}),
    ...headers,
  });
  res.end(isHtml ? body : JSON.stringify(body));
}

function bearerOk(req: IncomingMessage, token: string) {
  const h = req.headers.authorization ?? "";
  if (!h.startsWith("Bearer ")) return false;
  const a = createHash("sha256").update(h.slice(7)).digest();
  const b = createHash("sha256").update(token).digest();
  return timingSafeEqual(a, b);
}

export function createHttpServer(cs: Countersign, tokens: { agent: string; admin: string }, slack?: SlackApprovals): Server {
  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://local");
    const path = url.pathname;
    const method = req.method ?? "GET";
    try {
      if (path === "/healthz") return send(res, 200, { ok: true, mode: await cs.mode() });

      /* ---------- Slack interactivity (verified with the Slack signing secret) ---------- */
      if (path === "/slack/interactions" && method === "POST") {
        if (!slack) return send(res, 404, { error: "slack is not configured" });
        const r = await slack.handle(await readBody(req), req.headers);
        if (r.body === null) return void res.writeHead(r.status).end();
        return send(res, r.status, r.body);
      }

      /* ---------- approval page (capability URL: the k parameter is an HMAC of the id) ---------- */
      const ap = path.match(/^\/approve\/([0-9a-f-]{36})$/);
      if (ap) {
        const id = ap[1]!;
        const k = url.searchParams.get("k") ?? "";
        if (!cs.checkApprovalKey(id, k)) return send(res, 404, "<h1>Not found</h1>");
        if (method === "GET") {
          await cs.get(id); // expire if needed
          return send(res, 200, approvalPage((await cs.row(id))!, { key: k }));
        }
        if (method === "POST") {
          const form = new URLSearchParams(await readBody(req));
          const approver = form.get("approver") ?? "";
          try {
            if (form.get("action") === "deny") await cs.deny(id, approver);
            else await cs.approve(id, approver, form.get("typed") ?? undefined);
            const row = (await cs.row(id))!;
            return send(res, 200, approvalPage(row, { key: k, done: row.status === "ready" ? "Approved. The action can now run once, with exactly these values." : row.status === "denied" ? "Rejected." : "Your approval is recorded. Waiting for another approver." }));
          } catch (e) {
            return send(res, 200, approvalPage((await cs.row(id))!, { key: k, error: e instanceof Error ? e.message : "error" }));
          }
        }
      }

      /* ---------- change set review page (capability URL, like the approval page) ---------- */
      const cp = path.match(/^\/changesets\/([0-9a-f-]{36})(\/receipt)?$/);
      if (cp) {
        const id = cp[1]!;
        const k = url.searchParams.get("k") ?? "";
        if (!cs.checkChangeSetKey(id, k)) return send(res, 404, "<h1>Not found</h1>");
        if (cp[2] && method === "GET") return send(res, 200, await cs.receipt(id), { "content-disposition": `attachment; filename="countersign-receipt-${id}.json"` });
        const ctx = cs.changeSetPageContext(id, k);
        if (method === "GET") return send(res, 200, changeSetPage(await cs.changeSetView(id), await ctx));
        if (method === "POST") {
          const form = new URLSearchParams(await readBody(req));
          const approver = form.get("approver") ?? "";
          try {
            if (form.get("action") === "reject") await cs.rejectChangeSet(id, approver, "rejected on the review page");
            else await cs.approveChangeSet(id, approver, form.get("typed") ?? undefined);
            const v = await cs.changeSetView(id);
            const done = v.status === "rejected" ? "Rejected. Nothing ran." : v.status === "awaiting_review" ? "Your approval is recorded. Waiting for another approver." : "Approved. Countersign is running the operations in order. Refresh to follow along.";
            return send(res, 200, changeSetPage(v, { ...(await ctx), done }));
          } catch (e) {
            return send(res, 200, changeSetPage(await cs.changeSetView(id), { ...(await ctx), error: e instanceof Error ? e.message : "error" }));
          }
        }
      }

      /* ---------- agent API ---------- */
      if (path.startsWith("/v1/") && !path.startsWith("/v1/admin/")) {
        if (!bearerOk(req, tokens.agent) && !bearerOk(req, tokens.admin)) return send(res, 401, { error: "unauthorized" });

        if (method === "POST" && path === "/v1/decide") {
          const body = decideBody.parse(strictJson(await readBody(req)));
          return send(res, 200, await cs.decide(body));
        }
        if (method === "POST" && path === "/v1/changesets") {
          return send(res, 201, await cs.openChangeSet(openBody.parse(strictJson(await readBody(req)))));
        }
        const cm = path.match(/^\/v1\/changesets\/([0-9a-f-]{36})(?:\/(ops|submit|receipt)(?:\/(\d+))?)?$/);
        if (cm) {
          const [, id, sub, n] = cm as unknown as [string, string, string | undefined, string | undefined];
          if (!sub && method === "GET") return send(res, 200, await cs.changeSetView(id));
          if (sub === "ops" && !n && method === "POST") return send(res, 200, await cs.stage(id, stageBody.parse(strictJson(await readBody(req)))));
          if (sub === "ops" && n && method === "DELETE") return send(res, 200, await cs.removeOp(id, Number(n), "agent"));
          if (sub === "submit" && method === "POST") return send(res, 200, await cs.submit(id));
          if (sub === "receipt" && method === "GET") return send(res, 200, await cs.receipt(id));
        }
        const m = path.match(/^\/v1\/decisions\/([0-9a-f-]{36})(\/commit|\/execute)?$/);
        if (m) {
          const id = m[1]!;
          if (method === "GET" && !m[2]) return send(res, 200, await cs.get(id));
          if (method === "POST" && m[2]) {
            const body = z.object({ token: z.string(), ok: z.boolean().optional() }).parse(strictJson((await readBody(req)) || "{}"));
            if (m[2] === "/commit") return send(res, 200, await cs.commit(id, body.token, body.ok ?? true));
            return send(res, 200, await cs.execute(id, body.token));
          }
        }
      }

      /* ---------- admin API ---------- */
      if (path.startsWith("/v1/admin/")) {
        if (!bearerOk(req, tokens.admin)) return send(res, 401, { error: "unauthorized" });
        const actor = String(req.headers["x-countersign-actor"] ?? "admin").slice(0, 100);
        if (path === "/v1/admin/kill") {
          if (method === "GET") return send(res, 200, await cs.killSwitch());
          if (method === "POST") {
            const b = z.object({ all: z.boolean().default(false), tools: z.array(z.string()).default([]) }).parse(strictJson(await readBody(req)));
            await cs.setKillSwitch(b, actor);
            return send(res, 200, await cs.killSwitch());
          }
        }
        if (path === "/v1/admin/mode" && method === "POST") {
          const b = z.object({ mode: z.enum(["enforce", "shadow"]) }).parse(strictJson(await readBody(req)));
          await cs.setMode(b.mode, actor);
          return send(res, 200, { mode: await cs.mode() });
        }
        if (path === "/v1/admin/approvals" && method === "GET") {
          return send(res, 200, (await cs.pending()).map((r) => cs.view(r, false)));
        }
        const am = path.match(/^\/v1\/admin\/approvals\/([0-9a-f-]{36})$/);
        if (am && method === "POST") {
          const b = z.object({ approver: z.string().min(1), action: z.enum(["approve", "deny"]), typed: z.string().optional(), reason: z.string().optional() }).parse(strictJson(await readBody(req)));
          return send(res, 200, b.action === "approve" ? await cs.approve(am[1]!, b.approver, b.typed) : await cs.deny(am[1]!, b.approver, b.reason));
        }
        const acm = path.match(/^\/v1\/admin\/changesets\/([0-9a-f-]{36})$/);
        if (acm && method === "POST") {
          const b = z.object({ approver: z.string().min(1), action: z.enum(["approve", "reject"]), typed: z.string().optional(), reason: z.string().optional() }).parse(strictJson(await readBody(req)));
          return send(res, 200, b.action === "approve" ? await cs.approveChangeSet(acm[1]!, b.approver, b.typed) : await cs.rejectChangeSet(acm[1]!, b.approver, b.reason));
        }
        if (path === "/v1/admin/audit/verify" && method === "GET") return send(res, 200, await cs.verify());
        if (path === "/v1/admin/audit/checkpoint" && method === "POST") return send(res, 200, (await cs.checkpoint()) ?? { error: "no signing key or empty log" });
        if (path === "/v1/admin/audit/export" && method === "GET") {
          res.writeHead(200, { "content-type": "application/x-ndjson", "cache-control": "no-store" });
          return res.end((await cs.store.auditRows()).map((r) => JSON.stringify(r)).join("\n"));
        }
      }

      return send(res, 404, { error: "not found" });
    } catch (e) {
      if (e instanceof CountersignError) return send(res, e.status, { error: e.message });
      if (e instanceof z.ZodError) return send(res, 400, { error: "invalid request", issues: e.issues.map((i) => `${i.path.join(".")}: ${i.message}`) });
      if (e instanceof SyntaxError) return send(res, 400, { error: "invalid JSON" });
      console.error("[countersign]", e);
      return send(res, 500, { error: "internal error" });
    }
  });
}
