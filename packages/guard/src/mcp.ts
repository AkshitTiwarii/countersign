/**
 * Wrap any stdio MCP server with the guard:
 *
 *   countersign-guard mcp --name gmail -- npx -y @gongrzhe/server-gmail-autoauth-mcp
 *
 * Put that in Claude Desktop, Cursor, Gemini CLI, Codex or VS Code in place of the server's own command.
 * Every tools/call is checked first. Blocked calls return an error the model can read. Calls that need a
 * person are asked with MCP elicitation when the client supports it, then on your phone if that's set up,
 * and otherwise refused with an explanation, never silently allowed.
 */
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createInterface } from "node:readline";
import { audit, commitRan, evaluate, loadPolicy, loadSession, summarize } from "./guard";
import { effectiveConfig } from "./config";
import { askOnPhone } from "./phone";
import { syncToCloud } from "./cloud";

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
    try {
      const { policy } = loadPolicy(cwd);
      const r = evaluate(policy, call, loadSession(session));
      if (r.verdict !== "allow") audit({ kind: "decision", agent, session, tool: call.tool, verdict: r.verdict, reasons: r.reasons, summary, actions: r.actions.map((a) => a.tool), brief: r.brief });
      if (r.verdict === "block") {
        void syncToCloud({ timeoutMs: 1500 });
        return refuse(m.id, `Countersign blocked this: ${r.reasons[0]}.${r.remedy ? ` ${r.remedy.message}` : ""}`);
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
              : `Countersign: this needs a person's OK (${why}), and this app can't show an approval prompt. Ask the user to do it, or to turn on phone approvals with "countersign-guard phone".`,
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
    if (m.method === "initialize") elicitation = Boolean((m.params?.capabilities as Record<string, unknown> | undefined)?.elicitation);
    if (m.method === "tools/call") return void onToolCall(m);
    toServer(m);
  });

  createInterface({ input: child.stdout }).on("line", (line) => {
    try {
      const m = JSON.parse(line) as Msg;
      if (m.id !== undefined && ranCalls.has(m.id)) {
        const c = ranCalls.get(m.id)!;
        ranCalls.delete(m.id);
        if (!m.error) commitRan(loadPolicy(cwd).policy, { ...c, cwd, session, agent });
      }
    } catch {
      /* not JSON: pass through */
    }
    process.stdout.write(`${line}\n`);
  });

  child.on("exit", (code) => process.exit(code ?? 0));
  process.stdin.on("end", () => child.stdin.end());
}
