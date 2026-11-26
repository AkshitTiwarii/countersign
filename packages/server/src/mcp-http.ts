import { createServer, type IncomingMessage, type Server } from "node:http";
import { createHash, timingSafeEqual } from "node:crypto";
import { McpGuard, type CallCtx, type GuardOptions, type Json } from "./mcp-proxy";

/**
 * Streamable HTTP MCP proxy (spec 2025-11-25 and the stateless 2026-07-28 revision).
 *
 *   agent ──POST /mcp──► countersign mcp-http ──► upstream MCP server
 *
 * - Every tools/call is decided by Countersign; tools/list is pinned (see McpGuard).
 * - Upstream credentials are injected here (credential broker): the agent only holds a Countersign token.
 * - JSON and SSE (text/event-stream) responses are both handled; SSE is relayed event by event.
 * - Mcp-Method / Mcp-Name routing headers must match the body, so a gateway that routes on headers
 *   can't be tricked into treating a tools/call as something else.
 * - Countersign session = X-Countersign-Session header, else Mcp-Session-Id, else a per-proxy default.
 */
export type HttpProxyOptions = GuardOptions & {
  upstream: string;
  /** Headers added to every upstream request; values may reference ${ENV}. */
  upstreamHeaders: Record<string, string>;
  /** Clients must present this bearer token (the agent token). */
  clientToken: string;
  defaultSession: string;
  env?: NodeJS.ProcessEnv;
};

const MAX = 4 * 1024 * 1024;
const PASS_REQ = ["mcp-session-id", "mcp-protocol-version", "last-event-id", "mcp-method", "mcp-name"];
const PASS_RES = ["mcp-session-id", "mcp-protocol-version"];

function body(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    let n = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      n += c.length;
      if (n > MAX) {
        reject(new Error("too large"));
        req.destroy();
      } else chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function tokenOk(header: string | undefined, token: string) {
  if (!header?.startsWith("Bearer ")) return false;
  const a = createHash("sha256").update(header.slice(7)).digest();
  const b = createHash("sha256").update(token).digest();
  return timingSafeEqual(a, b);
}

export function createMcpHttpProxy(o: HttpProxyOptions): Server {
  const guard = new McpGuard(o);
  const f = o.fetchImpl ?? fetch;
  const env = o.env ?? process.env;
  const upstreamHeaders = () => {
    const h: Record<string, string> = {};
    for (const [k, v] of Object.entries(o.upstreamHeaders)) h[k] = v.replace(/\$\{(\w+)\}/g, (_, n: string) => env[n] ?? "");
    return h;
  };
  const passHeaders = (req: IncomingMessage) => {
    const h: Record<string, string> = {};
    for (const k of PASS_REQ) {
      const v = req.headers[k];
      if (typeof v === "string") h[k] = v;
    }
    return h;
  };

  return createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://local");
    if (url.pathname === "/healthz") return void res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}');
    if (url.pathname !== "/mcp") return void res.writeHead(404).end();
    if (!tokenOk(req.headers.authorization, o.clientToken)) return void res.writeHead(401, { "content-type": "application/json" }).end('{"error":"unauthorized"}');

    try {
      // GET (server-to-client stream) and DELETE (end session) are relayed as-is, with credentials injected.
      if (req.method === "GET" || req.method === "DELETE") {
        const up = await f(o.upstream, { method: req.method, headers: { accept: "text/event-stream", ...passHeaders(req), ...upstreamHeaders() } });
        const headers: Record<string, string> = { "content-type": up.headers.get("content-type") ?? "text/event-stream" };
        for (const k of PASS_RES) if (up.headers.get(k)) headers[k] = up.headers.get(k)!;
        res.writeHead(up.status, headers);
        if (!up.body) return void res.end();
        for await (const chunk of up.body as unknown as AsyncIterable<Uint8Array>) res.write(chunk);
        return void res.end();
      }
      if (req.method !== "POST") return void res.writeHead(405).end();

      const raw = await body(req);
      const parsed = JSON.parse(raw) as Json | Json[];
      const batch = Array.isArray(parsed);
      const msgs = batch ? parsed : [parsed];

      // Routing headers must agree with the body.
      const hMethod = req.headers["mcp-method"];
      const hName = req.headers["mcp-name"];
      if (!batch && typeof hMethod === "string" && hMethod !== msgs[0]!.method) return void res.writeHead(400).end('{"error":"Mcp-Method header does not match the request body"}');
      if (!batch && typeof hName === "string" && msgs[0]!.method === "tools/call" && hName !== (msgs[0]!.params as Json | undefined)?.name)
        return void res.writeHead(400).end('{"error":"Mcp-Name header does not match the request body"}');

      const session = (req.headers["x-countersign-session"] as string) || (req.headers["mcp-session-id"] as string) || o.defaultSession;
      const local: Json[] = [];
      const forward: Json[] = [];
      const ctxById = new Map<string, CallCtx>();
      for (const m of msgs) {
        const p = await guard.prepare(m, session);
        if ("reply" in p) local.push(p.reply);
        else {
          forward.push(p.forward);
          if (m.id !== undefined && p.ctx.kind !== "none") ctxById.set(JSON.stringify(m.id), p.ctx);
        }
      }

      if (!forward.length) {
        res.writeHead(200, { "content-type": "application/json" });
        return void res.end(JSON.stringify(batch ? local : local[0]));
      }

      const up = await f(o.upstream, {
        method: "POST",
        headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...passHeaders(req), ...upstreamHeaders() },
        body: JSON.stringify(batch ? forward : forward[0]),
      });
      const headers: Record<string, string> = {};
      for (const k of PASS_RES) if (up.headers.get(k)) headers[k] = up.headers.get(k)!;
      const ctype = up.headers.get("content-type") ?? "";

      const fix = async (m: Json) => {
        const ctx = m.id !== undefined ? ctxById.get(JSON.stringify(m.id)) : undefined;
        return ctx ? guard.finish(ctx, m) : m;
      };

      if (up.status === 202 || !up.body) {
        if (local.length) {
          res.writeHead(200, { "content-type": "application/json", ...headers });
          return void res.end(JSON.stringify(batch ? local : local[0]));
        }
        return void res.writeHead(up.status, headers).end();
      }

      if (ctype.includes("text/event-stream")) {
        res.writeHead(up.status, { "content-type": "text/event-stream", "cache-control": "no-store", ...headers });
        for (const m of local) res.write(`event: message\ndata: ${JSON.stringify(m)}\n\n`);
        const decoder = new TextDecoder();
        let buf = "";
        for await (const chunk of up.body as unknown as AsyncIterable<Uint8Array>) {
          buf += decoder.decode(chunk, { stream: true });
          let i: number;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const evt = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const dataLines = evt.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart());
            if (!dataLines.length) {
              res.write(`${evt}\n\n`);
              continue;
            }
            let out = dataLines.join("\n");
            try {
              const m = JSON.parse(out) as Json | Json[];
              const fixed = Array.isArray(m) ? await Promise.all(m.map(fix)) : await fix(m);
              out = JSON.stringify(fixed);
            } catch {
              /* not JSON-RPC, relay unchanged */
            }
            const meta = evt.split("\n").filter((l) => !l.startsWith("data:")).join("\n");
            res.write(`${meta ? `${meta}\n` : ""}data: ${out}\n\n`);
          }
        }
        if (buf.trim()) res.write(buf);
        return void res.end();
      }

      const text = await up.text();
      let reply: Json | Json[];
      try {
        const m = JSON.parse(text) as Json | Json[];
        reply = Array.isArray(m) ? await Promise.all(m.map(fix)) : await fix(m);
      } catch {
        res.writeHead(up.status, { "content-type": ctype || "text/plain", ...headers });
        return void res.end(text);
      }
      const all = [...local, ...(Array.isArray(reply) ? reply : [reply])];
      res.writeHead(up.status, { "content-type": "application/json", ...headers });
      res.end(JSON.stringify(batch ? all : all.length === 1 ? all[0] : all));
    } catch (e) {
      o.log(`proxy error: ${e instanceof Error ? e.message : e}`);
      if (!res.headersSent) res.writeHead(502, { "content-type": "application/json" });
      res.end('{"error":"proxy error"}');
    }
  });
}
