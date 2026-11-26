/**
 * The local guard: decides agent tool calls on your own machine, with no server.
 *
 * - Policy: the project's .countersign/policy.yaml, else ~/.countersign/policy.yaml, else every built-in pack.
 * - State: per-session budgets and labels in ~/.countersign/sessions, so "30 deletes an hour" and
 *   "nothing goes out after reading secrets" hold across separate tool calls.
 * - Log: every decision appended to ~/.countersign/audit.jsonl as a hash chain, so edits are detectable.
 *
 * Effects (budget spend, labels) are committed only after a call actually ran, so a call the user
 * declines costs nothing.
 */
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { parse as parseYaml } from "yaml";
import { commit, decide, parsePolicy, type CompiledPolicy, type Decision, type PolicyInput, type Remedy, type SessionState } from "@countersign/core";
import { actionsFor, type Action } from "./actions";
import { mergePolicies, packPolicy, DEFAULT_PACKS } from "./packs";
import { brief, reasonFor } from "./describe";
import { inspectCall, SHIELD_DEFAULTS, type Finding, type ShieldOptions } from "./shield";

export type Verdict = "allow" | "approve" | "block";
export type GuardResult = {
  verdict: Verdict;
  reasons: string[];
  /** The same reasons without any paths, commands or data: what may leave the machine. */
  brief: string[];
  remedy?: Remedy;
  actions: (Action & { verdict: Decision["verdict"] })[];
};

export const guardHome = () => process.env.COUNTERSIGN_HOME || join(homedir(), ".countersign");

/* ---------------------------------------------------------------- policy */

export type PolicyFile = PolicyInput & { packs?: string[]; shield?: Partial<ShieldOptions> };

export function findPolicyFile(cwd: string): string | null {
  const candidates = [process.env.COUNTERSIGN_POLICY, join(cwd, ".countersign", "policy.yaml"), join(guardHome(), "policy.yaml")];
  return candidates.find((p): p is string => Boolean(p && existsSync(p))) ?? null;
}

/** Built-in packs, then the file's own rules on top. `packs:` in the file picks which packs apply. */
export function loadPolicy(cwd: string): { policy: CompiledPolicy; source: string; shield: ShieldOptions } {
  const file = findPolicyFile(cwd);
  // The ignore hint stops bundlers (the hosted connector) tracing the whole project from this runtime path.
  const own = file ? ((parseYaml(readFileSync(/*turbopackIgnore: true*/ file, "utf8")) ?? {}) as PolicyFile) : {};
  const { packs = DEFAULT_PACKS, shield = {}, ...rules } = own;
  const merged = mergePolicies([packPolicy(packs), rules]);
  const parsed = parsePolicy(merged);
  if (!parsed.ok) throw new Error(`invalid policy ${file ?? "(built-in)"}: ${parsed.errors.map((e) => `${e.path}: ${e.message}`).join("; ")}`);
  const unknown = Object.keys(shield).filter((k) => !(k in SHIELD_DEFAULTS));
  if (unknown.length) throw new Error(`invalid policy ${file}: unknown shield option(s) ${unknown.join(", ")}. Known: ${Object.keys(SHIELD_DEFAULTS).join(", ")}`);
  return { policy: parsed.policy, source: file ?? `built-in packs (${packs.join(", ")})`, shield: { ...SHIELD_DEFAULTS, ...shield } };
}

/* ---------------------------------------------------------------- session state */

type Stored = { labels: string[]; spent: Record<string, number>; updated: number; strikes?: number[] };
/** Budgets and labels, plus when this session was last stopped (for the circuit breaker). */
export type GuardSession = SessionState & { strikes: number[] };
const sessionFile = (session: string) => join(guardHome(), "sessions", `${createHash("sha256").update(session).digest("hex").slice(0, 32)}.json`);

export function loadSession(session: string): GuardSession {
  try {
    const s = JSON.parse(readFileSync(sessionFile(session), "utf8")) as Stored;
    return { labels: new Set(s.labels), spent: new Map(Object.entries(s.spent)), approvalsRequested: 0, strikes: s.strikes ?? [] };
  } catch {
    return { labels: new Set(), spent: new Map(), approvalsRequested: 0, strikes: [] };
  }
}

function saveSession(session: string, st: SessionState & { strikes?: number[] }) {
  const f = sessionFile(session);
  mkdirSync(join(guardHome(), "sessions"), { recursive: true });
  const tmp = `${f}.${process.pid}.tmp`;
  const strikes = (st.strikes ?? []).filter((t) => Date.now() - t < 3600_000).slice(-50);
  writeFileSync(tmp, JSON.stringify({ labels: [...st.labels], spent: Object.fromEntries(st.spent), updated: Date.now(), strikes } satisfies Stored));
  renameSync(tmp, f);
}

/** Add labels learned from a call's output (it read secrets, it read a prompt injection). */
export function markSession(session: string, labels: string[]) {
  if (!labels.length) return;
  const st = loadSession(session);
  labels.forEach((l) => st.labels.add(l));
  saveSession(session, st);
}

/** Remember that this session was just stopped. Returns how many stops in the last 30 minutes, this one included. */
export function recordStrike(session: string, now = Date.now()): number {
  const st = loadSession(session);
  st.strikes.push(now);
  saveSession(session, st);
  return st.strikes.filter((t) => now - t < 30 * 60_000).length;
}

/* ---------------------------------------------------------------- decide */

/**
 * The actions this policy has an opinion on. With `default: allow`, a tool the policy never mentions
 * (an ordinary command, an MCP tool by its exact name) is left alone rather than treated as unknown.
 */
function relevantActions(policy: CompiledPolicy, call: { tool: string; input: Record<string, unknown>; cwd: string }): Action[] {
  const all = actionsFor(call.tool, call.input, { cwd: call.cwd, home: homedir() });
  if (policy.default !== "allow") return all;
  return all.filter((a) => policy.tools[a.tool] || policy.allow.includes(a.tool));
}

const RANK: Record<Decision["verdict"], number> = { allow: 0, override: 0, approve: 1, block: 2 };

export function evaluate(
  policy: CompiledPolicy,
  call: { tool: string; input: Record<string, unknown>; cwd: string; session: string; agent: string; sandbox?: boolean },
  state: SessionState & { strikes?: number[] },
  now = new Date(),
  shield: ShieldOptions | false = SHIELD_DEFAULTS,
): GuardResult & { decisions: Decision[]; findings: Finding[] } {
  const shellCtx = { cwd: call.cwd, home: call.sandbox ? "/home/user" : homedir(), files: !call.sandbox };
  const everything = actionsFor(call.tool, call.input, shellCtx);
  const actions = policy.default !== "allow" ? everything : everything.filter((a) => policy.tools[a.tool] || policy.allow.includes(a.tool));
  const findings = shield ? inspectCall(call, everything, state, shield, shellCtx, now.getTime()) : [];
  const ctx = { session: call.session, principal: call.agent, now: () => now };
  const decisions = actions.map((a) => decide(policy, a, state, ctx));
  let worst = 0;
  decisions.forEach((d) => (worst = Math.max(worst, RANK[d.verdict])));
  findings.forEach((f) => (worst = Math.max(worst, RANK[f.verdict])));
  const verdict: Verdict = worst === 2 ? "block" : worst === 1 ? "approve" : "allow";
  const relevant = decisions.map((d, i) => ({ d, a: actions[i]! })).filter(({ d }) => RANK[d.verdict] === worst && worst > 0);
  const top = findings.filter((f) => RANK[f.verdict] === worst && worst > 0);
  return {
    verdict,
    // Shield findings first: they name the specific danger better than the rule that also matched.
    reasons: [...new Set([...top.map((f) => f.reason), ...relevant.map(({ a, d }) => reasonFor(a, d))])],
    brief: [...new Set([...top.map((f) => f.brief), ...relevant.map(({ a, d }) => brief(a, d))])],
    remedy: top.find((f) => f.remedy)?.remedy ?? (relevant.some(({ d }) => d.reasons.some((x) => /session carries/.test(x)))
      ? { action: "ask_user", message: "Ask the user to send it themselves, or start a new session." }
      : relevant.some(({ d }) => d.reasons.some((x) => /budget .* exceeded/.test(x)))
        ? { action: "stop", message: "Stop here and tell the user what you were doing. The limit resets later, or the user can raise it in .countersign/policy.yaml." }
        : relevant.find(({ d }) => d.remedy)?.d.remedy),
    actions: [...findings.map((f) => ({ tool: f.tool, args: {}, verdict: f.verdict })), ...actions.map((a, i) => ({ ...a, verdict: decisions[i]!.verdict }))],
    decisions,
    findings,
  };
}

/** After a call ran: spend budgets and add labels (e.g. "this session has read secrets"). */
export function commitRan(policy: CompiledPolicy, call: { tool: string; input: Record<string, unknown>; cwd: string; session: string; agent: string }) {
  const state = loadSession(call.session);
  const r = evaluate(policy, call, state, new Date(), false);
  const actions = relevantActions(policy, call);
  // The call ran, so it was allowed or the person approved it: apply every action's effects.
  actions.forEach((a, i) => {
    const d = r.decisions[i]!;
    commit(policy, a, d.verdict === "block" ? { ...d, verdict: "allow" } : d, state);
  });
  saveSession(call.session, state);
}

/* ---------------------------------------------------------------- audit log */

const GENESIS = "0".repeat(64);
const auditFile = () => join(guardHome(), "audit.jsonl");
export type AuditEntry = {
  seq: number;
  ts: number;
  kind: string;
  agent: string;
  session: string;
  tool: string;
  verdict: string;
  reasons: string[];
  summary: string;
  /** Plain actions and detail-free reasons, the only parts ever sent to a dashboard. */
  actions?: string[];
  brief?: string[];
  prev: string;
  hash: string;
};

function lastEntry(): { seq: number; hash: string } {
  try {
    const text = readFileSync(auditFile(), "utf8").trimEnd();
    const line = text.slice(text.lastIndexOf("\n") + 1);
    const e = JSON.parse(line) as AuditEntry;
    return { seq: e.seq, hash: e.hash };
  } catch {
    return { seq: 0, hash: GENESIS };
  }
}

const entryHash = (e: Omit<AuditEntry, "hash">) =>
  createHash("sha256").update(JSON.stringify([e.prev, e.seq, e.ts, e.kind, e.agent, e.session, e.tool, e.verdict, e.reasons, e.summary, e.actions ?? [], e.brief ?? []])).digest("hex");

export function audit(e: { kind: string; agent: string; session: string; tool: string; verdict: string; reasons: string[]; summary: string; actions?: string[]; brief?: string[] }) {
  mkdirSync(guardHome(), { recursive: true });
  const last = lastEntry();
  const base = { seq: last.seq + 1, ts: Date.now(), ...e, prev: last.hash };
  appendFileSync(auditFile(), `${JSON.stringify({ ...base, hash: entryHash(base) })}\n`);
}

export function readAudit(): AuditEntry[] {
  if (!existsSync(auditFile())) return [];
  return readFileSync(auditFile(), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as AuditEntry);
}

export function verifyAudit(): { ok: boolean; count: number; brokenAt?: number } {
  let prev = GENESIS;
  const rows = readAudit();
  for (const r of rows) {
    const { hash, ...rest } = r;
    if (r.prev !== prev || entryHash(rest) !== hash) return { ok: false, count: rows.length, brokenAt: r.seq };
    prev = hash;
  }
  return { ok: true, count: rows.length };
}

/** One readable line for the log: what the call would do. */
export function summarize(tool: string, input: Record<string, unknown>): string {
  const s = (k: string) => (typeof input[k] === "string" ? (input[k] as string) : "");
  return (s("command") || s("file_path") || s("url") || s("path") || JSON.stringify(input)).replace(/\s+/g, " ").slice(0, 160) || tool;
}
