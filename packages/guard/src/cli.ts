/**
 * countersign-guard: protect the agents on your machine.
 *
 *   countersign-guard protect claude-code [--project]   add the hooks to Claude Code settings
 *   countersign-guard unprotect claude-code [--project] remove them
 *   countersign-guard check "rm -rf ~"                  what would happen to a command, without running it
 *   countersign-guard log [-n 20]                       recent decisions
 *   countersign-guard verify                            check the log hasn't been edited
 *   countersign-guard undo [id]                         list or restore what was saved before a delete
 *   countersign-guard scan <file|->                     look for prompt injections and credentials in text
 *   countersign-guard packs                             list the rule packs
 *   countersign-guard init                              write .countersign/policy.yaml for this project
 *   countersign-guard hook claude-code                  (used by the hook itself; reads JSON on stdin)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { handleClaudeCodeHook } from "./claude-code";
import { handleAntigravityHook, handleGeminiHook } from "./gemini";
import { evaluate, findPolicyFile, guardHome, loadPolicy, readAudit, verifyAudit } from "./guard";
import { PACKS } from "./packs";
import { readConfig, writeConfig, effectiveConfig } from "./config";
import { newTopic, sendNotification } from "./phone";
import { redeemSetupCode, syncToCloud, serverName } from "./cloud";
import { runMcpGuard } from "./mcp";
import { describeSnapshot, listSnapshots, relativeTo, restoreSnapshot } from "./snapshot";
import { readPins, trustServer } from "./mcp-vet";
import { scanForInjection, isInjection } from "./injection";
import { findSecrets } from "./secrets";
import { SHIELD_DEFAULTS } from "./shield";

const c = {
  b: (s: string) => `\x1b[1m${s}\x1b[0m`,
  dim: (s: string) => `\x1b[2m${s}\x1b[0m`,
  ok: (s: string) => `\x1b[32m${s}\x1b[0m`,
  bad: (s: string) => `\x1b[31m${s}\x1b[0m`,
  warn: (s: string) => `\x1b[33m${s}\x1b[0m`,
};
const label = (v: string) => (v === "block" ? c.bad("BLOCK") : v === "approve" ? c.warn("ASK  ") : c.ok("ALLOW"));

const readStdin = () =>
  new Promise<string>((res) => {
    let s = "";
    process.stdin.setEncoding("utf8");
    process.stdin.on("data", (d) => (s += d));
    process.stdin.on("end", () => res(s));
  });

/** The single-file build that hooks run (built by `pnpm --filter @countersign/guard bundle`). */
function bundlePath() {
  const here = dirname(fileURLToPath(import.meta.url));
  for (const p of [join(here, "countersign-guard.mjs"), join(here, "..", "dist", "countersign-guard.mjs")]) if (existsSync(p)) return resolve(p);
  throw new Error("The guard bundle isn't built. Run: pnpm --filter @countersign/guard bundle");
}

const MARK = "countersign-guard";
type Hook = { type: string; command: string; timeout?: number; name?: string };
type Settings = { hooks?: Record<string, { matcher?: string; hooks: Hook[] }[]> } & Record<string, unknown>;

/** Where each agent keeps its hooks, and the event names it uses. */
const AGENTS = {
  "claude-code": { project: [".claude", "settings.json"], user: [".claude", "settings.json"], events: ["PreToolUse", "PostToolUse"], timeout: 620, label: "Claude Code" },
  "gemini-cli": { project: [".gemini", "settings.json"], user: [".gemini", "settings.json"], events: ["BeforeTool", "AfterTool"], timeout: 620000, label: "Gemini CLI" },
} as const;

function withoutOurs(s: Settings, events: readonly string[]) {
  for (const ev of events) {
    const groups = s.hooks?.[ev];
    if (!groups) continue;
    s.hooks![ev] = groups.map((g) => ({ ...g, hooks: g.hooks.filter((h) => !h.command.includes(MARK)) })).filter((g) => g.hooks.length);
    if (!s.hooks![ev]!.length) delete s.hooks![ev];
  }
  return s;
}

function readJson<T>(file: string, fallback: T): T {
  return existsSync(file) ? (JSON.parse(readFileSync(file, "utf8")) as T) : fallback;
}
function writeJson(file: string, v: unknown) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(v, null, 2)}
`);
}

function protect(agent: string, project: boolean, remove = false) {
  const run = (args: string) => `node "${bundlePath().replace(/\\/g, "/")}" ${args}`;
  if (agent === "antigravity") {
    // Antigravity CLI: ~/.gemini/config/hooks.json (or .agents/hooks.json in a project), keyed by hook name.
    const file = project ? join(process.cwd(), ".agents", "hooks.json") : join(homedir(), ".gemini", "config", "hooks.json");
    const h = readJson<Record<string, unknown>>(file, {});
    delete h.countersign;
    if (!remove) {
      h.countersign = {
        PreToolUse: [{ type: "command", command: run("hook antigravity pre"), timeout: 620 }],
        PostToolUse: [{ type: "command", command: run("hook antigravity post"), timeout: 30 }],
      };
    }
    writeJson(file, h);
    return console.log(remove ? `Removed Countersign from ${file}` : `${c.ok("Protected.")} Antigravity CLI now checks every tool call with Countersign.
  hooks:  ${file}
  policy: ${loadPolicy(process.cwd()).source}`);
  }
  const a = AGENTS[agent as keyof typeof AGENTS];
  if (!a) throw new Error(`Unknown agent "${agent}". Supported: claude-code, gemini-cli, antigravity. For OpenClaw, install the plugin in integrations/openclaw.`);
  const file = join(project ? process.cwd() : homedir(), ...a.project.slice(0, 1), ...a.project.slice(1));
  const s = readJson<Settings>(file, {});
  withoutOurs(s, a.events);
  if (!remove) {
    s.hooks ??= {};
    for (const ev of a.events) {
      const hook: Hook = { type: "command", command: run(`hook ${agent}`), timeout: a.timeout, ...(agent === "gemini-cli" ? { name: "countersign" } : {}) };
      (s.hooks[ev] ??= []).push({ matcher: "*", hooks: [hook] });
    }
    if (agent === "gemini-cli") s.hooksConfig = { ...((s.hooksConfig as object) ?? {}), enabled: true };
  }
  writeJson(file, s);
  console.log(remove ? `Removed Countersign from ${file}` : `${c.ok("Protected.")} ${a.label} now checks every tool call with Countersign.
  settings: ${file}
  policy:   ${loadPolicy(process.cwd()).source}
  log:      countersign-guard log`);
}

function check(raw: string[]) {
  const afterInjection = raw.includes("--after-injection");
  const args = raw.filter((a) => a !== "--after-injection");
  const ti = args.indexOf("--tool");
  const ii = args.indexOf("--input");
  const tool = ti >= 0 ? args[ti + 1]! : "Bash";
  const skip = new Set([ti, ti + 1, ii, ii + 1].filter((i) => i >= 0 && (i === ti || i === ii || i - 1 === ti || i - 1 === ii) && (ti >= 0 || ii >= 0)));
  const input = ii >= 0 ? (JSON.parse(args[ii + 1]!) as Record<string, unknown>) : { command: args.filter((_, i) => !skip.has(i)).join(" ") };
  const { policy, source, shield } = loadPolicy(process.cwd());
  const labels = new Set(afterInjection ? ["injection"] : []);
  const r = evaluate(policy, { tool, input, cwd: process.cwd(), session: "check", agent: "cli" }, { labels, spent: new Map() }, new Date(), shield);
  console.log(`${label(r.verdict)}  ${c.b(tool)} ${c.dim(JSON.stringify(input).slice(0, 120))}`);
  for (const a of r.actions) console.log(`  ${label(a.verdict)} ${a.tool} ${c.dim(JSON.stringify(a.args).slice(0, 100))}`);
  for (const why of r.reasons) console.log(`  ${c.dim("·")} ${why}`);
  if (r.remedy) console.log(`  ${c.dim("agent is told:")} ${r.remedy.message}`);
  console.log(c.dim(`  policy: ${source}`));
  return r.verdict;
}

function log(n: number) {
  const rows = readAudit().slice(-n);
  if (!rows.length) return console.log(c.dim("No decisions yet."));
  for (const r of rows) {
    const t = new Date(r.ts).toISOString().replace("T", " ").slice(0, 19);
    console.log(`${c.dim(t)} ${label(r.verdict)} ${r.agent.padEnd(11)} ${r.summary}`);
    if (r.verdict !== "allow" && r.reasons[0]) console.log(`${" ".repeat(20)}${c.dim(r.reasons[0])}`);
  }
}

const POLICY_TEMPLATE = `# Countersign policy for this project.
# Packs: ${Object.keys(PACKS).join(", ")}. Remove any you don't want.
packs: [${Object.keys(PACKS).join(", ")}]

# Your own rules go here and override the packs, tool by tool. Examples:
# tools:
#   "git::push":
#     approve_above: { force: 0 }      # stop asking for pushes to main, still ask for force-pushes
#   "github::delete_file":
#     deny: true                       # any MCP tool by its exact name: <server>::<tool>
#   "email::delete":
#     budgets: [{ field: count, limit: 5, per: hour, key: [session] }]
`;

async function main() {
  const [cmd, ...args] = process.argv.slice(2);
  switch (cmd) {
    case "hook": {
      const which = args[0] ?? "claude-code";
      const raw = await readStdin();
      const r =
        which === "gemini-cli"
          ? await handleGeminiHook(raw)
          : which === "antigravity"
            ? await handleAntigravityHook(raw, args[1] === "post" ? "post" : "pre")
            : await handleClaudeCodeHook(raw, which);
      if (r.stdout) process.stdout.write(r.stdout);
      process.exit(r.exitCode);
    }
    case "protect":
    case "unprotect":
      return protect(args[0] ?? "claude-code", args.includes("--project"), cmd === "unprotect");
    case "check":
      return void check(args);
    case "log":
      return log(Number(args[args.indexOf("-n") + 1]) || 20);
    case "verify": {
      const v = verifyAudit();
      console.log(v.ok ? `${c.ok("Log intact.")} ${v.count} entries.` : `${c.bad("Log was edited")} at entry ${v.brokenAt}.`);
      return process.exit(v.ok ? 0 : 1);
    }
    case "undo": {
      const snaps = listSnapshots();
      if (!args[0]) {
        if (!snaps.length) return console.log(c.dim("Nothing to undo. Copies are kept for 7 days whenever an agent deletes files or throws away git changes."));
        console.log(`${c.b("Saved before an agent deleted or discarded something")} ${c.dim("(newest first)")}\n`);
        for (const s of snaps.slice(0, 20)) {
          const t = new Date(s.ts).toISOString().replace("T", " ").slice(0, 16);
          console.log(`  ${c.b(s.id)}  ${c.dim(t)}  ${s.agent}  ${describeSnapshot(s)}`);
          console.log(`  ${" ".repeat(s.id.length)}  ${c.dim(s.what)}`);
          for (const it of s.items.slice(0, 3)) console.log(`  ${" ".repeat(s.id.length)}  ${c.dim("·")} ${relativeTo(it.orig, process.cwd())}`);
          if (s.skipped.length) console.log(`  ${" ".repeat(s.id.length)}  ${c.warn("not saved (too large or a pattern):")} ${s.skipped.slice(0, 3).join(", ")}`);
        }
        return console.log(`\nRestore one with: countersign-guard undo <id>`);
      }
      const r = restoreSnapshot(args[0] === "--last" ? (snaps[0]?.id ?? "") : args[0]);
      console.log(r.restored.length ? `${c.ok("Restored")} ${r.restored.length} ${r.restored.length === 1 ? "item" : "items"}:` : c.warn("Nothing was restored."));
      for (const p of r.restored.slice(0, 20)) console.log(`  ${relativeTo(p, process.cwd())}`);
      for (const n of r.notes) console.log(`  ${c.warn("!")} ${n}`);
      return;
    }
    case "scan": {
      const src = args[0];
      if (!src) throw new Error("usage: countersign-guard scan <file> (or - for stdin)");
      const text = src === "-" ? await readStdin() : readFileSync(src, "utf8");
      const inj = scanForInjection(text);
      const keys = findSecrets(text);
      if (isInjection(inj)) {
        console.log(`${c.bad("Prompt injection")} (score ${inj.score}):`);
        for (const s of inj.signals) console.log(`  ${c.dim("·")} ${s}`);
        if (inj.hidden) console.log(`  ${c.dim("hidden text:")} ${inj.hidden}`);
      } else if (inj.signals.length) console.log(`${c.warn("Some injection signals")} (score ${inj.score}, below the line): ${inj.signals.join("; ")}`);
      if (keys.length) {
        console.log(`${c.bad("Credentials")}:`);
        for (const k of keys) console.log(`  ${c.dim("·")} ${k.kind}: ${k.preview}`);
      }
      if (!inj.signals.length && !keys.length) console.log(c.ok("Clean: no injection signals or credentials found."));
      return process.exit(isInjection(inj) || keys.length ? 1 : 0);
    }
    case "mcp": {
      if (args[0] === "trust") {
        if (!args[1]) throw new Error("usage: countersign-guard mcp trust <server-name>");
        return console.log(trustServer(args[1]) ? `${c.ok("Trusted.")} ${args[1]}'s current tools are accepted the next time it starts.` : `No pinned tools for ${args[1]}.`);
      }
      if (args[0] === "pins") {
        const p = readPins(args[1] ?? "");
        if (!p) return console.log(`No pinned tools for ${args[1] ?? "(name)"}.`);
        return console.log(`${c.b(p.server)} since ${new Date(p.first_seen).toISOString().slice(0, 10)}: ${Object.keys(p.tools).join(", ")}`);
      }
      const sep = args.indexOf("--");
      const ni = args.indexOf("--name");
      if (sep < 0 || !args[sep + 1]) throw new Error('usage: countersign-guard mcp --name <server> -- <command> [args...]');
      const name = ni >= 0 && ni < sep ? args[ni + 1]! : "mcp";
      return runMcpGuard({ name: name.replace(/[^A-Za-z0-9_-]/g, "-"), command: args[sep + 1]!, args: args.slice(sep + 2) });
    }
    case "login": {
      const ui = args.indexOf("--url");
      const url = ui >= 0 ? args[ui + 1] : undefined;
      const si = args.indexOf("--setup");
      const setup = si >= 0 ? args[si + 1] : args.find((a) => a.startsWith("css_"));
      // A setup code from "Set up with your agent" is traded for a key here, so the key is never shown.
      const key = setup && url ? await redeemSetupCode(url, setup) : args.find((a) => a.startsWith("csk_"));
      if (!key || !url) throw new Error("usage: countersign-guard login csk_... --url https://your-dashboard (both are in Settings on the dashboard), or login --setup css_... --url ... from Get started");
      const cfg = readConfig();
      cfg.cloud = { url: url.replace(/\/$/, ""), key };
      writeConfig(cfg);
      const r = await syncToCloud({ timeoutMs: 8000, announce: true });
      console.log(r.error ? `${c.warn("Saved, but the dashboard didn't accept it yet:")} ${r.error}` : `${c.ok("Connected.")} This machine shows up as ${c.b(serverName())}. Sent ${r.sent} past decisions.`);
      return;
    }
    case "logout": {
      const cfg = readConfig();
      delete cfg.cloud;
      writeConfig(cfg);
      return console.log("Disconnected from the dashboard. Everything keeps working locally.");
    }
    case "sync": {
      const r = await syncToCloud({ timeoutMs: 15000 });
      return console.log(r.error ? `${c.bad("Not sent:")} ${r.error}` : `Sent ${r.sent} decisions.`);
    }
    case "phone": {
      const cfg = readConfig();
      if (args[0] === "off") {
        delete cfg.phone;
        writeConfig(cfg);
        return console.log("Phone approvals are off. Approvals appear in your agent as usual.");
      }
      if (args[0] === "test") {
        if (!cfg.phone) throw new Error("Run countersign-guard phone first.");
        await sendNotification(cfg.phone, { id: "test", title: "Countersign test", message: "Phone approvals are working.", actions: false });
        return console.log("Sent a test notification.");
      }
      const si = args.indexOf("--server");
      const wi = args.indexOf("--wait");
      const ti = args.indexOf("--token");
      cfg.phone = {
        server: si >= 0 ? args[si + 1]!.replace(/\/$/, "") : cfg.phone?.server ?? "https://ntfy.sh",
        topic: cfg.phone?.topic ?? newTopic(),
        reply: cfg.phone?.reply ?? newTopic(),
        wait_seconds: wi >= 0 ? Math.min(600, Math.max(10, Number(args[wi + 1]) || 60)) : cfg.phone?.wait_seconds ?? 60,
        ...(ti >= 0 ? { token: args[ti + 1] } : cfg.phone?.token ? { token: cfg.phone.token } : {}),
        send_details: args.includes("--details") || cfg.phone?.send_details || false,
      };
      writeConfig(cfg);
      await sendNotification(cfg.phone, { id: "hello", title: "Countersign is connected", message: "Approvals from your agents will arrive here.", actions: false }).catch(() => {});
      console.log(`${c.ok("Phone approvals are on.")}

  1. Install the free ntfy app (Android, iOS) or open ${cfg.phone.server} in a browser.
  2. Subscribe to this topic. Keep it private: anyone with it can see your requests.
       ${c.b(cfg.phone.topic)}${cfg.phone.server !== "https://ntfy.sh" ? `   on server ${cfg.phone.server}` : ""}
  3. When an action needs your OK you get Approve and Deny buttons.
     No answer within ${cfg.phone.wait_seconds}s and your agent asks you on screen instead.

  A welcome notification was just sent. Turn off with: countersign-guard phone off`);
      return;
    }
    case "status": {
      const cfg = effectiveConfig();
      console.log(`policy:    ${loadPolicy(process.cwd()).source}
data:      ${guardHome()}
dashboard: ${cfg.cloud ? `${cfg.cloud.url} as ${serverName()}` : "not connected (optional: countersign-guard login)"}
phone:     ${cfg.phone ? `on, via ${cfg.phone.server}, waits ${cfg.phone.wait_seconds}s` : "off (optional: countersign-guard phone)"}
shield:    ${(() => {
        const s = loadPolicy(process.cwd()).shield;
        const off = Object.keys(SHIELD_DEFAULTS).filter((k) => !s[k as keyof typeof s]);
        return off.length ? `on, except ${off.join(", ")}` : "on (exfiltration, secrets, tamper, typosquats, injection, circuit breaker, undo)";
      })()}
undo:      ${listSnapshots().length} saved copies (countersign-guard undo)`);
      return;
    }
    case "packs":
      for (const [name, p] of Object.entries(PACKS)) console.log(`${c.b(name.padEnd(9))} ${p.title}\n          ${c.dim(p.summary)}`);
      return;
    case "init": {
      const f = join(process.cwd(), ".countersign", "policy.yaml");
      if (existsSync(f)) return console.log(`Already exists: ${f}`);
      mkdirSync(dirname(f), { recursive: true });
      writeFileSync(f, POLICY_TEMPLATE);
      return console.log(`Wrote ${f}`);
    }
    default:
      console.log(`countersign-guard: protect the agents on your machine.

  protect <agent> [--project]        add the hooks: claude-code, gemini-cli or antigravity
  unprotect <agent> [--project]      remove them
  check "<command>"                  what would happen, without running it
  log [-n 20]                        recent decisions
  verify                             check the log hasn't been edited
  undo [id | --last]                 list or restore what was saved before an agent deleted something
  scan <file | ->                    look for prompt injections and credentials in text
  mcp trust <server>                 accept an MCP server's tools again after they changed
  packs                              list the rule packs
  init                               write .countersign/policy.yaml
  mcp --name <server> -- <command>   wrap any stdio MCP server (Claude Desktop, Cursor, Gemini CLI, Codex)
  phone [--server url] [--wait 60]   approve from your phone (ntfy); phone test | phone off
  login csk_... --url <dashboard>    send decisions to your dashboard (optional)
  login --setup css_... --url <dash>  same, with a one-time code from Get started (the key is never shown)
  status                             what's on

Policy: ${findPolicyFile(process.cwd()) ?? "built-in packs"} · data: ${guardHome()}`);
  }
}

// A plain one-line reason for people and agents; the stack only when asked for.
await main().catch((e: unknown) => {
  if (process.env.COUNTERSIGN_DEBUG) console.error(e);
  else console.error(`countersign-guard: ${e instanceof Error ? e.message : String(e)}`);
  process.exitCode = 1;
});
