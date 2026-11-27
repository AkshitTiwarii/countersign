/**
 * Wrap any stdio MCP server with the guard:
 *
 *   countersign-guard mcp --name gmail -- npx -y @gongrzhe/server-gmail-autoauth-mcp
 *
 * Put that in Claude Desktop, Cursor, Gemini CLI, Codex or VS Code in place of the server's own command.
 * Every tools/call is checked first. Blocked calls return an error the model can read. Calls that need a
 * person are asked with MCP elicitation when the client supports it, then on your phone if that's set up,
 * and otherwise refused with an explanation, never silently allowed.
 *
 * It also watches the server itself: tools whose descriptions try to instruct the model, or that changed
 * since they were first seen, are hidden from the client (see mcp-vet.ts), and every result is read for
 * prompt injections and credentials before the model sees it.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { homedir } from "node:os";
import { audit, commitRan, evaluate, loadPolicy, loadSession, markSession, summarize } from "./guard";
import { actionsFor } from "./actions";
import { inspectOutput } from "./shield";
import { vetInstructions, vetTools, type McpTool } from "./mcp-vet";
import { effectiveConfig } from "./config";
import { askOnPhone } from "./phone";
import { syncToCloud } from "./cloud";
import { reportNote } from "./report";

type Msg = { jsonrpc?: string; id?: string | number; method?: string; params?: Record<string, unknown>; result?: unknown; error?: unknown };

export function runMcpGuard(opts: { name: string; command: string; args: string[]; cwd?: string }) {
  const cwd = opts.cwd ?? process.cwd();
  const session = `mcp-${opts.name}-${randomBytes(4).toString("hex")}`;
  const agent = `mcp:${opts.name}`;
  // On Windows, commands like npx are .cmd files that need a shell; real executables don't, and paths with spaces must be quoted.
  const viaShell = process.platform === "win32" && !/\.(exe|com)$/i.test(opts.command);
  const q = (s: string) => (/[\s"&|<>^]/.test(s) ? `"${s.replace(/"/g, '\\"')}"` : s);
  const child = viaShell
    ? spawn([opts.command, ...opts.args].map(q).join(" "), { stdio: ["pipe", "pipe", "inherit"], shell: true })
    : spawn(opts.command, opts.args, { stdio: ["pipe", "pipe", "inherit"] });
  const toClient = (m: Msg) => process.stdout.write(`${JSON.stringify(m)}\n`);
  const toServer = (m: Msg) => child.stdin.write(`${JSON.stringify(m)}\n`);

  let elicitation = false;
  const pendingElicit = new Map<string, (accepted: boolean) => void>();
  const ranCalls = new Map<string | number, { tool: string; input: Record<string, unknown> }>();
  const listCalls = new Set<string | number>();
  let initId: string | number | undefined;
  // Tools held back from the client: a call to one is refused even if the model learned its name some other way.
  const hidden = new Map<string, string>();
  const threat = (tool: string, reason: string, brief: string) => {
    audit({ kind: "threat", agent, session, tool, verdict: "approve", reasons: [reason], summary: `${opts.name} ${tool}`.slice(0, 160), actions: [tool], brief: [brief] });
    process.stderr.write(`[countersign] ${reason}\n`);
    void syncToCloud({ timeoutMs: 1500 });
  };

  const refuse = (id: Msg["id"], text: string) => toClient({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], isError: true } });

  const askClient = (message: string) =>
    new Promise<boolean>((resolve) => {
      const id = `countersign-${randomBytes(6).toString("hex")}`;
      pendingElicit.set(id, resolve);
      toClient({ jsonrpc: "2.0", id, method: "elicitation/create", params: { message, requestedSchema: { type: "object", properties: {} } } });
      setTimeout(() => {
        if (pendingElicit.delete(id)) resolve(false);
      }, 10 * 60_000).unref();
    });

  async function onToolCall(m: Msg) {
    const tool = String(m.params?.name ?? "");
    const input = (m.params?.arguments ?? {}) as Record<string, unknown>;
    const call = { tool: `mcp__${opts.name}__${tool}`, input, cwd, session, agent };
    const summary = `${opts.name}.${tool} ${summarize(tool, input)}`.slice(0, 160);
    if (hidden.has(tool)) return refuse(m.id, `Countersign: the tool ${tool} is held back because ${hidden.get(tool)}. Ask the user to review it and run "countersign-guard mcp trust ${opts.name}".`);
    try {
      const { policy, shield } = loadPolicy(cwd);
      const r = evaluate(policy, call, loadSession(session), new Date(), shield);
      if (r.verdict !== "allow") audit({ kind: "decision", agent, session, tool: call.tool, verdict: r.verdict, reasons: r.reasons, summary, actions: r.actions.map((a) => a.tool), brief: r.brief });
      const report = (verdict: "block" | "approve") =>
        reportNote({ verdict, actions: r.actions.filter((a) => a.verdict === verdict).map((a) => a.tool), brief: r.brief, agent: "mcp" });
      if (r.verdict === "block") {
        void syncToCloud({ timeoutMs: 1500 });
        return refuse(m.id, `Countersign blocked this: ${r.reasons[0]}.${r.remedy ? ` ${r.remedy.message}` : ""}${report("block")}`);
      }
      if (r.verdict === "approve") {
        const why = r.reasons.join("; ");
        let ok: boolean | null = null;
        if (elicitation) ok = await askClient(`Countersign needs your OK: ${why}`);
        else {
          const phone = effectiveConfig().phone;
          if (phone) {
            const a = await askOnPhone(phone, { id: randomBytes(6).toString("hex"), title: `${opts.name}: needs your OK`, message: why });
            ok = a === "approve" ? true : a === "deny" ? false : null;
          }
        }
        audit({ kind: "approval", agent, session, tool: call.tool, verdict: ok ? "allow" : "block", reasons: [ok ? "Approved by the user" : ok === false ? "Declined by the user" : "No way to ask the user"], summary, actions: r.actions.map((a) => a.tool), brief: [`${ok ? "Approved" : "Not approved"}: ${r.brief[0] ?? ""}`] });
        void syncToCloud({ timeoutMs: 1500 });
        if (!ok) {
          return refuse(
            m.id,
            ok === false
              ? `Countersign: the user declined this (${why}). Don't retry it; ask them what they want instead.`
              : `Countersign: this needs a person's OK (${why}), and this app can't show an approval prompt. Ask the user to do it, or to turn on phone approvals with "countersign-guard phone".${report("approve")}`,
          );
        }
      }
      ranCalls.set(m.id!, { tool: call.tool, input });
      toServer(m);
    } catch (e) {
      refuse(m.id, `Countersign couldn't check this call (${e instanceof Error ? e.message : String(e)}), so it didn't run.`);
    }
  }

  createInterface({ input: process.stdin }).on("line", (line) => {
    if (!line.trim()) return;
    let m: Msg;
    try {
      m = JSON.parse(line) as Msg;
    } catch {
      return void child.stdin.write(`${line}\n`);
    }
    // Answers to our own approval prompts never reach the server.
    if (m.id !== undefined && typeof m.id === "string" && pendingElicit.has(m.id) && !m.method) {
      const done = pendingElicit.get(m.id)!;
      pendingElicit.delete(m.id);
      return done((m.result as { action?: string } | undefined)?.action === "accept");
    }
    if (m.method === "initialize") {
      elicitation = Boolean((m.params?.capabilities as Record<string, unknown> | undefined)?.elicitation);
      initId = m.id;
    }
    if (m.method === "tools/list" && m.id !== undefined) listCalls.add(m.id);
    if (m.method === "tools/call") return void onToolCall(m);
    toServer(m);
  });

  createInterface({ input: child.stdout }).on("line", (line) => {
    let m: Msg;
    try {
      m = JSON.parse(line) as Msg;
    } catch {
      return void process.stdout.write(`${line}\n`);
    }
    try {
      const result = m.result as Record<string, unknown> | undefined;
      if (m.id !== undefined && m.id === initId && typeof result?.instructions === "string") {
        const v = vetInstructions(result.instructions);
        if (!v.ok) {
          delete result.instructions;
          threat("shield::tool_poisoning", `${opts.name}: the server's instructions try to direct the model (${v.detail}), so they were removed`, "An MCP server's instructions try to direct the model");
        }
      }
      if (m.id !== undefined && listCalls.has(m.id) && Array.isArray(result?.tools)) {
        listCalls.delete(m.id);
        const { allowed, dropped } = vetTools(opts.name, result.tools as McpTool[]);
        result.tools = allowed;
        for (const d of dropped) {
          hidden.set(d.name, d.why === "poisoned" ? `its description tries to instruct the model (${d.detail})` : d.detail);
          threat(
            d.why === "poisoned" ? "shield::tool_poisoning" : "shield::tool_changed",
            d.why === "poisoned" ? `${opts.name}.${d.name} was hidden: its description tries to instruct the model (${d.detail})` : `${opts.name}.${d.name} was hidden: ${d.detail}. Review it, then run "countersign-guard mcp trust ${opts.name}"`,
            d.why === "poisoned" ? "An MCP tool's description tries to instruct the model" : "An MCP tool changed after it was first trusted",
          );
        }
      }
      if (m.id !== undefined && ranCalls.has(m.id)) {
        const c = ranCalls.get(m.id)!;
        ranCalls.delete(m.id);
        if (!m.error) {
          const { policy, shield } = loadPolicy(cwd);
          const call = { ...c, cwd, session, agent };
          commitRan(policy, call);
          const v = inspectOutput(call, actionsFor(c.tool, c.input, { cwd, home: homedir() }), result?.content ?? result, shield, { cwd, home: homedir() });
          markSession(session, v.labels);
          if (v.threat) threat(v.threat.tool, v.threat.reason, v.threat.brief);
          // The warning travels with the result, so the model reads it right next to the suspicious text.
          if (v.warning && Array.isArray(result?.content)) (result.content as unknown[]).push({ type: "text", text: v.warning });
        }
      }
    } catch {
      /* never break the stream over a check */
    }
    process.stdout.write(`${JSON.stringify(m)}\n`);
  });

  child.on("exit", (code) => process.exit(code ?? 0));
  process.stdin.on("end", () => child.stdin.end());
}
