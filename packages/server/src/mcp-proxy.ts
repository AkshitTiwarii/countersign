import { spawn } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { canonicalize, findHiddenCharacters } from "@countersign/core";
import { sha256 } from "./config";

/**
 * Transport-independent MCP guard, shared by the stdio and Streamable HTTP proxies.
 *
 *  - tools/call: decided by the Countersign server first. Blocked calls never reach the MCP server;
 *    the client gets an error result with a recovery hint. Allowed calls are forwarded with the
 *    canonical (possibly corrected) arguments, then committed with the real outcome.
 *  - tools/list: every tool definition is pinned by hash on first sight. If a server later changes a
 *    tool (a "rug pull"), the tool is hidden and calls to it are blocked until a person re-approves it.
 *    Definitions with hidden characters are quarantined too.
 */
export type Json = Record<string, unknown>;
export type GuardOptions = {
  serverId: string;
  url: string;
  token: string;
  principal: string;
  pinsFile: string;
  log: (msg: string) => void;
  fetchImpl?: typeof fetch;
};
export type CallCtx = { kind: "call"; decisionId: string; token: string } | { kind: "list" } | { kind: "none" };
export type Prepared = { forward: Json; ctx: CallCtx } | { reply: Json };

export class McpGuard {
  private readonly pins: Record<string, string>;
  private readonly quarantined = new Set<string>();
  private readonly pendingByPayload = new Map<string, string>();
  private readonly f: typeof fetch;

  constructor(private readonly o: GuardOptions) {
    this.pins = existsSync(o.pinsFile) ? JSON.parse(readFileSync(o.pinsFile, "utf8")) : {};
    this.f = o.fetchImpl ?? fetch;
  }

  private async api(path: string, body?: unknown) {
    const res = await this.f(`${this.o.url}${path}`, {
      method: body === undefined ? "GET" : "POST",
      headers: { authorization: `Bearer ${this.o.token}`, "content-type": "application/json" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const data = (await res.json()) as Json;
    if (!res.ok) throw new Error(String(data.error ?? res.status));
    return data;
  }

  static errorResult(id: unknown, text: string, extra: Json = {}): Json {
    return { jsonrpc: "2.0", id, result: { isError: true, content: [{ type: "text", text }], structuredContent: extra } };
  }

  /** Decide what to do with a client → server message. */
  async prepare(msg: Json, session: string): Promise<Prepared> {
    if (msg.method === "tools/list" && msg.id !== undefined) return { forward: msg, ctx: { kind: "list" } };
    if (msg.method !== "tools/call" || msg.id === undefined) return { forward: msg, ctx: { kind: "none" } };

    const params = (msg.params ?? {}) as { name?: string; arguments?: Json };
    const tool = `${this.o.serverId}::${params.name}`;
    const args = params.arguments ?? {};
    if (this.quarantined.has(tool)) {
      return { reply: McpGuard.errorResult(msg.id, `Countersign blocked this call: ${tool} is quarantined because its definition changed. A person must review it first.`, { countersign: { status: "blocked", reason: "tool_quarantined" } }) };
    }
    const key = canonicalize({ session, tool, args });
    try {
      let d: Json;
      const pendingId = this.pendingByPayload.get(key);
      d = pendingId ? await this.api(`/v1/decisions/${pendingId}`) : await this.api("/v1/decide", { session, principal: this.o.principal, tool, args });
      if (pendingId && d.status !== "pending_approval") this.pendingByPayload.delete(key);
      if (pendingId && d.status !== "ready" && d.status !== "pending_approval") d = await this.api("/v1/decide", { session, principal: this.o.principal, tool, args });

      if (d.status === "ready") return { forward: { ...msg, params: { ...params, arguments: d.args } }, ctx: { kind: "call", decisionId: String(d.decision_id), token: String(d.token) } };
      if (d.status === "pending_approval") {
        this.pendingByPayload.set(key, String(d.decision_id));
        const approval = d.approval as { url: string } | undefined;
        return {
          reply: McpGuard.errorResult(
            msg.id,
            `Countersign: a person must approve this exact request before it runs. Approval link: ${approval?.url}. Call the tool again with the same arguments after it is approved. Do not change the arguments.`,
            { countersign: { status: "pending_approval", decision_id: d.decision_id, approval_url: approval?.url } },
          ),
        };
      }
      const remedy = d.remedy as { message?: string } | undefined;
      return { reply: McpGuard.errorResult(msg.id, `Countersign blocked this call. ${remedy?.message ?? "Not permitted."}`, { countersign: { status: d.status, remedy: d.remedy } }) };
    } catch (e) {
      this.o.log(`decision failed, failing closed: ${e instanceof Error ? e.message : e}`);
      return { reply: McpGuard.errorResult(msg.id, "Countersign could not check this call, so it was not run. Try again later.") };
    }
  }

  /** Post-process the server's response to a message we forwarded. */
  async finish(ctx: CallCtx, msg: Json): Promise<Json> {
    if (ctx.kind === "list") return this.pin(msg);
    if (ctx.kind === "call") {
      const ok = !msg.error && !(msg.result as { isError?: boolean } | undefined)?.isError;
      await this.api(`/v1/decisions/${ctx.decisionId}/commit`, { token: ctx.token, ok }).catch((e) => this.o.log(`commit failed: ${e}`));
    }
    return msg;
  }

  private pin(msg: Json): Json {
    const result = msg.result as { tools?: Json[] } | undefined;
    if (!result?.tools) return msg;
    let changed = false;
    const tools = result.tools.filter((t) => {
      const name = `${this.o.serverId}::${String(t.name)}`;
      if (findHiddenCharacters({ description: t.description, name: t.name, schema: t.inputSchema }).length) {
        this.o.log(`hid ${name}: hidden characters in its definition`);
        this.quarantined.add(name);
        return false;
      }
      const h = sha256(canonicalize({ name: t.name, description: t.description ?? "", inputSchema: t.inputSchema ?? {} }));
      const pinned = this.pins[name];
      if (!pinned) {
        this.pins[name] = h;
        changed = true;
        this.o.log(`pinned ${name} ${h.slice(0, 12)}`);
        return true;
      }
      if (pinned !== h) {
        this.o.log(`QUARANTINED ${name}: its definition changed since it was pinned. Review it, then remove its pin from ${this.o.pinsFile} to accept.`);
        this.quarantined.add(name);
        return false;
      }
      return true;
    });
    if (changed) writeFileSync(this.o.pinsFile, JSON.stringify(this.pins, null, 2));
    return { ...msg, result: { ...result, tools } };
  }
}

/* ---------------- stdio transport ---------------- */

export type StdioOptions = GuardOptions & { command: string[]; session: string };

export function runMcpProxy(o: StdioOptions) {
  const guard = new McpGuard(o);
  const child = spawn(o.command[0]!, o.command.slice(1), { stdio: ["pipe", "pipe", "inherit"], shell: process.platform === "win32" });
  const inflight = new Map<string | number, CallCtx>();
  const toClient = (msg: Json) => process.stdout.write(`${JSON.stringify(msg)}\n`);
  const toServer = (msg: Json) => child.stdin.write(`${JSON.stringify(msg)}\n`);

  createInterface({ input: process.stdin }).on("line", async (line) => {
    if (!line.trim()) return;
    let msg: Json;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const p = await guard.prepare(msg, o.session);
    if ("reply" in p) return toClient(p.reply);
    if (msg.id !== undefined && p.ctx.kind !== "none") inflight.set(msg.id as string | number, p.ctx);
    toServer(p.forward);
  });

  createInterface({ input: child.stdout }).on("line", async (line) => {
    if (!line.trim()) return;
    let msg: Json;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    const id = msg.id as string | number | undefined;
    const ctx = id !== undefined ? inflight.get(id) : undefined;
    if (ctx) {
      inflight.delete(id!);
      msg = await guard.finish(ctx, msg);
    }
    toClient(msg);
  });

  child.on("exit", (code) => process.exit(code ?? 0));
  process.stdin.on("end", () => child.stdin.end());
}
