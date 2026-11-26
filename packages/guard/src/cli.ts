/**
 * countersign-guard: protect the agents on your machine.
 *
 *   countersign-guard protect claude-code [--project]   add the hooks to Claude Code settings
 *   countersign-guard unprotect claude-code [--project] remove them
 *   countersign-guard check "rm -rf ~"                  what would happen to a command, without running it
 *   countersign-guard log [-n 20]                       recent decisions
 *   countersign-guard verify                            check the log hasn't been edited
 *   countersign-guard packs                             list the rule packs
 *   countersign-guard init                              write .countersign/policy.yaml for this project
 *   countersign-guard hook claude-code                  (used by the hook itself; reads JSON on stdin)
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { handleClaudeCodeHook } from "./claude-code";
import { evaluate, findPolicyFile, guardHome, loadPolicy, readAudit, verifyAudit } from "./guard";
import { PACKS } from "./packs";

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
type Settings = { hooks?: Record<string, { matcher?: string; hooks: { type: string; command: string; timeout?: number }[] }[]> } & Record<string, unknown>;

function settingsFile(project: boolean) {
  return project ? join(process.cwd(), ".claude", "settings.json") : join(homedir(), ".claude", "settings.json");
}

function withoutOurs(s: Settings) {
  for (const ev of ["PreToolUse", "PostToolUse"]) {
    const groups = s.hooks?.[ev];
    if (!groups) continue;
    s.hooks![ev] = groups.map((g) => ({ ...g, hooks: g.hooks.filter((h) => !h.command.includes(MARK)) })).filter((g) => g.hooks.length);
    if (!s.hooks![ev]!.length) delete s.hooks![ev];
  }
  return s;
}

function protect(agent: string, project: boolean, remove = false) {
  if (agent !== "claude-code") throw new Error(`Only claude-code is supported so far (got "${agent}").`);
  const file = settingsFile(project);
  const s: Settings = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : {};
  withoutOurs(s);
  if (!remove) {
    const command = `node "${bundlePath().replace(/\\/g, "/")}" hook claude-code`;
    s.hooks ??= {};
    for (const ev of ["PreToolUse", "PostToolUse"]) (s.hooks[ev] ??= []).push({ matcher: "*", hooks: [{ type: "command", command, timeout: 15 }] });
  }
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, `${JSON.stringify(s, null, 2)}\n`);
  console.log(remove ? `Removed Countersign from ${file}` : `${c.ok("Protected.")} Claude Code now checks every tool call with Countersign.\n  settings: ${file}\n  policy:   ${loadPolicy(process.cwd()).source}\n  log:      countersign-guard log`);
}

function check(args: string[]) {
  const ti = args.indexOf("--tool");
  const ii = args.indexOf("--input");
  const tool = ti >= 0 ? args[ti + 1]! : "Bash";
  const skip = new Set([ti, ti + 1, ii, ii + 1].filter((i) => i >= 0 && (i === ti || i === ii || i - 1 === ti || i - 1 === ii) && (ti >= 0 || ii >= 0)));
  const input = ii >= 0 ? (JSON.parse(args[ii + 1]!) as Record<string, unknown>) : { command: args.filter((_, i) => !skip.has(i)).join(" ") };
  const { policy, source } = loadPolicy(process.cwd());
  const r = evaluate(policy, { tool, input, cwd: process.cwd(), session: "check", agent: "cli" }, { labels: new Set(), spent: new Map() });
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
      const r = handleClaudeCodeHook(await readStdin(), args[0] ?? "claude-code");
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

  protect claude-code [--project]    add the hooks to Claude Code settings
  unprotect claude-code [--project]  remove them
  check "<command>"                  what would happen, without running it
  log [-n 20]                        recent decisions
  verify                             check the log hasn't been edited
  packs                              list the rule packs
  init                               write .countersign/policy.yaml

Policy: ${findPolicyFile(process.cwd()) ?? "built-in packs"} · data: ${guardHome()}`);
  }
}

await main();
