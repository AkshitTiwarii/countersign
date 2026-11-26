import { evaluate, ExprError } from "./expr";
import { findHiddenCharacters } from "./canonical";
import { budgetsOf, sinkOf, sinkRank, type Budget, type CompiledPolicy, type Sink, type ToolRule } from "./policy";

export type Verdict = "allow" | "approve" | "block" | "override";

export type ToolCall = { tool: string; args: Record<string, unknown> };

/** What the agent should do next. Returned with every non-allow decision so agents can recover instead of retrying blindly. */
export type Remedy = {
  action: "wait_for_approval" | "reduce" | "stop" | "ask_user" | "retry_later";
  message: string;
};

export type Reservation = { key: string; amount: number; limit: number };

export type Decision = {
  verdict: Verdict;
  reasons: string[];
  /** Arguments after deterministic overrides. These are the bytes that may execute. */
  args: Record<string, unknown>;
  overrides: Record<string, [unknown, unknown]>;
  approval?: { approvers: 1 | 2; confirmField?: string; confirmValue?: unknown; confirmIsMoney?: boolean };
  remedy?: Remedy;
  /** Budget amounts to reserve atomically before executing. */
  reservations: Reservation[];
  /** Session labels after this call executes. */
  labels: string[];
  sink: Sink;
};

export type Recomputers = Record<string, Record<string, (args: Record<string, unknown>) => unknown>>;

export type SessionState = {
  labels: Set<string>;
  /** Spent (or reserved) amount per budget key. */
  spent: Map<string, number>;
  approvalsRequested?: number;
};

export function newSession(): SessionState {
  return { labels: new Set(), spent: new Map(), approvalsRequested: 0 };
}

export type DecideContext = {
  recompute?: Recomputers;
  now?: () => Date;
  principal?: string;
  session?: string;
  /** Results of the tool's declared fact resolvers, already fetched by the caller. */
  facts?: Record<string, unknown>;
  /** Emergency stop: everything, or specific tools. */
  killSwitch?: { all?: boolean; tools?: string[] };
  /** The call is being staged into a change set: it is reviewed with the whole set, not on its own. */
  inChangeSet?: boolean;
};
/** @deprecated alias kept for the playground */
export type EngineOptions = DecideContext;

const num = (v: unknown): number | undefined => (typeof v === "number" && Number.isFinite(v) ? v : undefined);
const fmt = (n: number) => (Number.isInteger(n) ? n.toLocaleString("en-US") : n.toLocaleString("en-US", { maximumFractionDigits: 2 }));

function windowId(per: Budget["per"], now: Date, session?: string) {
  if (per === "session") return `s:${session ?? "default"}`;
  const iso = now.toISOString();
  return per === "hour" ? iso.slice(0, 13) : iso.slice(0, 10);
}

/** The storage key for a budget: tool, field, window and the declared key parts (e.g. principal, customer). */
export function budgetKey(tool: string, b: Budget, args: Record<string, unknown>, ctx: DecideContext): string {
  const now = (ctx.now ?? (() => new Date()))();
  const parts = b.key.map((k) => {
    if (k === "principal") return `principal=${ctx.principal ?? "anon"}`;
    if (k === "session") return `session=${ctx.session ?? "default"}`;
    if (k.startsWith("args.")) return `${k}=${String(args[k.slice(5)] ?? "")}`;
    return `${k}=?`;
  });
  return [tool, b.field, windowId(b.per, now, ctx.session), ...parts].join("|");
}

/** All budget keys a call would touch, so callers can load their current totals before deciding. */
export function budgetKeysFor(policy: CompiledPolicy, call: ToolCall, ctx: DecideContext = {}): string[] {
  return budgetsOf(policy.tools[call.tool]).map((b) => budgetKey(call.tool, b, call.args, ctx));
}

function labelsFor(policy: CompiledPolicy, tool: string): string[] {
  const rule = policy.tools[tool];
  const l = policy.labels[tool];
  const fromMap = l ? (Array.isArray(l) ? l : [l]) : [];
  return [...new Set([...fromMap, ...(rule?.labels ?? [])])];
}

/**
 * Pure, deterministic decision for one tool call. Same policy + state + call + context = same answer.
 * Does not mutate state; apply effects with `commit` (in-memory) or the server's reserve/commit.
 */
export function decide(policy: CompiledPolicy, call: ToolCall, state: SessionState, ctx: DecideContext = {}): Decision {
  const reasons: string[] = [];
  const overrides: Decision["overrides"] = {};
  let args = call.args;
  const rule: ToolRule | undefined = policy.tools[call.tool];
  const allowlisted = policy.allow.includes(call.tool);
  const sink: Sink = rule ? sinkOf(rule) : allowlisted ? "internal" : "third_party";
  const added = labelsFor(policy, call.tool);
  const nextLabels = [...new Set([...state.labels, ...added])];

  const out = (verdict: Verdict, extra: Partial<Decision> = {}): Decision => ({
    verdict,
    reasons,
    args,
    overrides,
    reservations: [],
    labels: verdict === "block" ? [...state.labels] : nextLabels,
    sink,
    ...extra,
  });
  const block = (why: string, remedy: Remedy): Decision => {
    reasons.push(why);
    return out("block", { remedy });
  };

  // 1. Emergency stop.
  if (ctx.killSwitch?.all || ctx.killSwitch?.tools?.includes(call.tool)) {
    return block("kill switch is on", { action: "stop", message: "An operator has paused this action. Do not retry; tell the user it is paused." });
  }

  // 2. Known tool?
  if (!rule && !allowlisted) {
    if (policy.default === "deny") {
      return block(`no rule for ${call.tool} · default deny`, { action: "stop", message: `The tool ${call.tool} is not permitted. Use a different approach or ask the user.` });
    }
    reasons.push("no rule · default allow");
  }
  if (allowlisted && !rule) reasons.push("allowlisted");
  if (rule?.deny) return block("tool denied by policy", { action: "stop", message: `The tool ${call.tool} is not permitted.` });
  if (rule?.changeset_only && !ctx.inChangeSet) {
    return block("this tool only runs inside an approved change set", { action: "stop", message: `Stage ${call.tool} in a change set instead of calling it directly.` });
  }

  // 3. Hidden or reordering characters can make an approval card lie. Reject them outright.
  const hidden = findHiddenCharacters(args);
  if (hidden.length) {
    return block(`hidden characters in ${hidden.join(", ")}`, { action: "stop", message: "The request contains invisible characters and was rejected." });
  }

  const now = (ctx.now ?? (() => new Date()))();
  const scopeFor = (a: Record<string, unknown>) => ({ args: a, facts: ctx.facts ?? {}, principal: ctx.principal ?? null, session: ctx.session ?? null, now: now.getTime() });

  // 4. Cross-step exfiltration guard, based on what the session has already touched.
  //    A tool may declare a destination-scoped exception (e.g. reply only to the verified customer).
  if (sinkRank(sink) >= sinkRank("third_party") && policy.block_outbound_when.length > 0) {
    let excepted = false;
    const exc = policy._taintedAllow.get(call.tool);
    if (exc) {
      try {
        excepted = evaluate(exc, scopeFor(args)) === true;
      } catch {
        excepted = false;
      }
      if (excepted) reasons.push("tainted session, but destination is allowed by tainted_allow_if");
    }
    if (!excepted && policy.block_outbound_when.every((l) => state.labels.has(l))) {
      return block(`session carries ${policy.block_outbound_when.join(" + ")} → data cannot leave the company`, {
        action: "ask_user",
        message: "This session has read untrusted content and customer data, so nothing can be sent outside the company. Ask a person to send it.",
      });
    }
  }

  // 5. Deterministic overrides (recompute) before limits, so limits see corrected values.
  if (rule?.recompute) {
    const patched = { ...args };
    if (Array.isArray(rule.recompute)) {
      const fns = ctx.recompute?.[call.tool] ?? {};
      for (const field of rule.recompute) {
        const fn = fns[field];
        if (!fn) return block(`no recompute function registered for ${call.tool}.${field}`, { action: "retry_later", message: "This action is misconfigured. Tell the user." });
        const server = fn(args);
        if (!Object.is(server, args[field])) {
          overrides[field] = [args[field], server];
          patched[field] = server;
        }
      }
    } else {
      for (const [field, c] of policy._recompute.get(call.tool) ?? []) {
        let server: unknown;
        try {
          server = evaluate(c, scopeFor(args));
        } catch (e) {
          return block(`recompute ${field} failed: ${e instanceof ExprError ? e.message : String(e)}`, { action: "stop", message: "The request is missing data needed to check it." });
        }
        if (typeof server === "number") server = Math.round(server * 100) / 100;
        if (!Object.is(server, args[field])) {
          overrides[field] = [args[field], server];
          patched[field] = server;
        }
      }
    }
    args = patched;
  }

  // 6. Per-call caps.
  for (const [field, limit] of Object.entries(rule?.max ?? {})) {
    const v = num(args[field]);
    if (v === undefined) return block(`${field} must be a number`, { action: "stop", message: `${field} must be a number.` });
    if (v > limit) return block(`${field} ${fmt(v)} > max ${fmt(limit)}`, { action: "reduce", message: `${field} must be at most ${fmt(limit)}.` });
  }

  // 7. Guards: business rules over args and trusted facts. Any evaluation error fails closed.
  const guardRules = rule?.guards ?? [];
  const compiled = policy._guards.get(call.tool) ?? [];
  for (let i = 0; i < compiled.length; i++) {
    const g = guardRules[i]!;
    let ok: unknown;
    try {
      ok = evaluate(compiled[i]!, scopeFor(args));
    } catch (e) {
      return block(`${g.message} (could not check: ${e instanceof ExprError ? e.message : String(e)})`, { action: "stop", message: g.remedy ?? g.message });
    }
    if (!ok) return block(g.message, { action: g.remedy ? "reduce" : "stop", message: g.remedy ?? g.message });
  }

  // 8. Cumulative budgets, keyed by whatever the policy declares (principal, customer, session...).
  const reservations: Reservation[] = [];
  for (const b of budgetsOf(rule)) {
    const v = num(args[b.field]);
    if (v === undefined) return block(`${b.field} must be a number`, { action: "stop", message: `${b.field} must be a number.` });
    const key = budgetKey(call.tool, b, args, ctx);
    const spent = state.spent.get(key) ?? 0;
    const after = spent + v;
    if (after > b.limit) {
      return block(`${b.per} budget ${fmt(after)} / ${fmt(b.limit)} exceeded`, {
        action: "reduce",
        message: `Only ${fmt(Math.max(0, b.limit - spent))} is left in this ${b.per}'s budget. Use a smaller amount or ask a person.`,
      });
    }
    reservations.push({ key, amount: v, limit: b.limit });
    reasons.push(`budget ${fmt(after)} / ${fmt(b.limit)} ${b.per === "day" ? "today" : b.per === "hour" ? "this hour" : "this session"}`);
  }

  for (const [f, [m, s]] of Object.entries(overrides)) reasons.push(`${f}: model ${String(m)} → server ${String(s)}`);

  // 9. Human approval.
  let needsApproval = rule?.approve === "always";
  let confirmField = rule?.confirm_field;
  if (needsApproval) reasons.push("always requires approval");
  if (rule?.approve_above && rule.approve !== "never") {
    for (const [field, threshold] of Object.entries(rule.approve_above)) {
      const v = num(args[field]);
      if (v !== undefined && v > threshold) {
        needsApproval = true;
        confirmField ??= field;
        reasons.push(`${field} ${fmt(v)} > ${fmt(threshold)} → human`);
      }
    }
  }
  if (added.length) reasons.push(`+ ${added.join(", ")}`);

  // Staged operations are approved together, as one change set.
  if (ctx.inChangeSet) {
    if (needsApproval) reasons.push("reviewed with the change set");
    return out(Object.keys(overrides).length ? "override" : "allow", { reservations });
  }

  if (needsApproval) {
    if ((state.approvalsRequested ?? 0) >= policy.max_approvals_per_session) {
      return block("too many approval requests in this session", { action: "stop", message: "This session has asked for too many approvals and is paused. Tell the user." });
    }
    return out("approve", {
      reservations,
      approval: {
        approvers: rule?.two_person ? 2 : 1,
        confirmField,
        confirmValue: confirmField ? args[confirmField] : undefined,
        confirmIsMoney: confirmField ? (rule?.money ?? []).includes(confirmField) : undefined,
      },
      remedy: { action: "wait_for_approval", message: "A person must approve this exact request. Wait for the decision; do not retry or change the request." },
    });
  }
  return out(Object.keys(overrides).length ? "override" : "allow", { reservations });
}

/** Apply an executed call's effects to an in-memory session (used by the playground and tests). */
export function commit(policy: CompiledPolicy, call: ToolCall, decision: Decision, state: SessionState, _ctx: DecideContext = {}): void {
  if (decision.verdict === "block") return;
  for (const r of decision.reservations) state.spent.set(r.key, (state.spent.get(r.key) ?? 0) + r.amount);
  for (const l of decision.labels) state.labels.add(l);
  if (decision.verdict === "approve") state.approvalsRequested = (state.approvalsRequested ?? 0) + 1;
  void policy;
}
