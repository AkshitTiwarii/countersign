import { z } from "zod";
import { compile, evaluate, ExprError, type Compiled } from "./expr";

/**
 * Change sets: authorize the outcome, not each call.
 *
 * An agent stages its writes into a change set instead of executing them. Countersign checks every
 * staged operation as usual, then checks rules over the whole set (totals, duplicates, pairings),
 * shows one person the aggregate impact, and only then runs the writes in a declared order, with
 * compensation if something fails part way. Everything here is pure and deterministic.
 */

const ruleSchema = z
  .object({
    expr: z.string().min(1),
    message: z.string().min(1),
    remedy: z.string().optional(),
  })
  .strict();

const invariantSchema = z
  .object({
    name: z.string().min(1).max(120),
    expr: z.string().min(1),
    message: z.string().min(1).optional(),
  })
  .strict();

const metricSchema = z
  .object({
    label: z.string().min(1).max(80),
    expr: z.string().min(1),
    money: z.boolean().default(false),
  })
  .strict();

const compensationSchema = z
  .object({
    /** The tool that reverses this one (it must be executable by the server). */
    tool: z.string().min(1),
    /** Arguments as expressions over { args, result } of the executed operation. */
    args: z.record(z.string().min(1), z.string().min(1)),
  })
  .strict();

const NAME = /^[a-z][a-z0-9_]{0,40}$/;
const RESERVED = new Set(["all", "mandate", "it"]);

export const changeSetTemplateSchema = z
  .object({
    description: z.string().max(500).optional(),
    /** Write tools that are staged into this change set. They run only after the set is approved. */
    operations: z.array(z.string().min(1)).min(1),
    /** Tools that must never appear in this change set. An attempt is recorded as an exception. */
    forbidden: z.array(z.string().min(1)).default([]),
    /** The mandate's limits. A change set may be opened with tighter limits, never looser ones. */
    limits: z.record(z.string().regex(NAME), z.number().finite()).default({}),
    /** Named lists of operations for rules and summaries, e.g. payouts: payments::payout.create. */
    groups: z.record(z.string().regex(NAME), z.string().min(1)).default({}),
    /** Checked for each operation when it is staged, and again just before it runs. Scope: args, facts, mandate. */
    rules: z.record(z.string().min(1), z.array(ruleSchema)).default({}),
    /** Checked just before an operation runs. Scope adds `staged`: the facts seen at staging, to detect changes since. */
    preconditions: z.record(z.string().min(1), z.array(ruleSchema)).default({}),
    /** Rules over the whole set. Scope: all, mandate, and each group. */
    invariants: z.array(invariantSchema).default([]),
    /** Headline numbers for the reviewer. */
    summary: z.array(metricSchema).default([]),
    /** The summary label the reviewer must type to approve (for example the total payout). */
    confirm: z.string().optional(),
    currency: z.string().regex(/^[A-Z]{3}$/).optional(),
    /** Execution order by tool. Tools not listed run afterwards. Irreversible steps (like emails) belong last. */
    order: z.array(z.string().min(1)).default([]),
    compensate: z.record(z.string().min(1), compensationSchema).default({}),
    on_failure: z.enum(["compensate", "stop"]).default("compensate"),
    two_person: z.boolean().default(false),
    ttl_minutes: z.number().int().positive().max(7 * 24 * 60).default(60),
    max_ops: z.number().int().positive().max(5000).default(500),
  })
  .strict()
  .superRefine((t, ctx) => {
    for (const g of Object.keys(t.groups)) if (RESERVED.has(g)) ctx.addIssue({ code: "custom", path: ["groups", g], message: `"${g}" is a reserved name` });
    for (const [g, tool] of Object.entries(t.groups)) if (!t.operations.includes(tool)) ctx.addIssue({ code: "custom", path: ["groups", g], message: `${tool} is not one of this change set's operations` });
    if (t.confirm && !t.summary.some((m) => m.label === t.confirm)) ctx.addIssue({ code: "custom", path: ["confirm"], message: "confirm must name a summary label" });
    for (const tool of t.order) if (!t.operations.includes(tool)) ctx.addIssue({ code: "custom", path: ["order"], message: `${tool} is not one of this change set's operations` });
    for (const tool of t.forbidden) if (t.operations.includes(tool)) ctx.addIssue({ code: "custom", path: ["forbidden"], message: `${tool} is both allowed and forbidden` });
  });

export type ChangeSetTemplate = z.infer<typeof changeSetTemplateSchema>;

export type CompiledTemplate = ChangeSetTemplate & {
  name: string;
  _rules: Map<string, Compiled[]>;
  _pre: Map<string, Compiled[]>;
  _invariants: Compiled[];
  _summary: Compiled[];
  _compensate: Map<string, Map<string, Compiled>>;
};

export function compileTemplate(name: string, t: ChangeSetTemplate, onError: (path: string, message: string) => void): CompiledTemplate {
  const c = (path: string, src: string): Compiled | null => {
    try {
      return compile(src);
    } catch (e) {
      onError(path, e instanceof ExprError ? e.message : String(e));
      return null;
    }
  };
  const many = (base: string, m: Record<string, { expr: string }[]>) =>
    new Map(Object.entries(m).map(([tool, rs]) => [tool, rs.map((r, i) => c(`${base}.${tool}.${i}`, r.expr)).filter(Boolean) as Compiled[]]));
  return {
    ...t,
    name,
    _rules: many(`changesets.${name}.rules`, t.rules),
    _pre: many(`changesets.${name}.preconditions`, t.preconditions),
    _invariants: t.invariants.map((r, i) => c(`changesets.${name}.invariants.${i}`, r.expr)).filter(Boolean) as Compiled[],
    _summary: t.summary.map((m, i) => c(`changesets.${name}.summary.${i}`, m.expr)).filter(Boolean) as Compiled[],
    _compensate: new Map(
      Object.entries(t.compensate).map(([tool, comp]) => [
        tool,
        new Map(Object.entries(comp.args).map(([k, src]) => [k, c(`changesets.${name}.compensate.${tool}.args.${k}`, src)!] as const)),
      ]),
    ),
  };
}

/* ---------------------------------------------------------------- mandate */

/** The limits a change set runs under: the template's, optionally tightened. Loosening is an error. */
export function resolveMandate(t: CompiledTemplate, requested: Record<string, number> = {}): Record<string, number> {
  const out = { ...t.limits };
  for (const [k, v] of Object.entries(requested)) {
    if (!(k in t.limits)) throw new Error(`unknown limit "${k}" for change set ${t.name}`);
    if (typeof v !== "number" || !Number.isFinite(v)) throw new Error(`limit "${k}" must be a number`);
    if (v > t.limits[k]!) throw new Error(`limit "${k}" can only be tightened (template allows at most ${t.limits[k]})`);
    out[k] = v;
  }
  return out;
}

/* ---------------------------------------------------------------- operations */

export type StagedOp = { n: number; tool: string; args: Record<string, unknown>; facts: Record<string, unknown> };

/** Check one operation against the template's per-operation rules (at staging and again before it runs). */
export function checkOperation(
  t: CompiledTemplate,
  op: { tool: string; args: Record<string, unknown>; facts: Record<string, unknown> },
  mandate: Record<string, number>,
  extra: { staged?: Record<string, unknown>; preconditions?: boolean } = {},
): { message: string; remedy?: string } | null {
  if (t.forbidden.includes(op.tool)) return { message: `${op.tool} is forbidden in a ${t.name} change set`, remedy: `Do not use ${op.tool} for this task. Leave it for a person.` };
  if (!t.operations.includes(op.tool)) return { message: `${op.tool} is not part of a ${t.name} change set`, remedy: `Only these operations can be staged: ${t.operations.join(", ")}.` };
  const scope = { args: op.args, facts: op.facts, mandate, staged: extra.staged ?? {} };
  const run = (decls: { message: string; remedy?: string }[] | undefined, compiled: Compiled[] | undefined) => {
    for (let i = 0; i < (compiled?.length ?? 0); i++) {
      const r = decls![i]!;
      let ok: unknown;
      try {
        ok = evaluate(compiled![i]!, scope);
      } catch (e) {
        return { message: `${r.message} (could not check: ${e instanceof ExprError ? e.message : String(e)})`, remedy: r.remedy };
      }
      if (!ok) return { message: r.message, remedy: r.remedy };
    }
    return null;
  };
  return run(t.rules[op.tool], t._rules.get(op.tool)) ?? (extra.preconditions ? run(t.preconditions[op.tool], t._pre.get(op.tool)) : null);
}

/* ---------------------------------------------------------------- the whole set */

export type Metric = { label: string; value: unknown; money: boolean };
export type Violation = { name: string; message: string };
export type Evaluation = { summary: Metric[]; violations: Violation[]; order: number[] };

const REF = /^\$ref:(\d+)(?:\.([A-Za-z0-9_.]+))?$/;

/** Placeholders like "$ref:3.id" that point at the result of an earlier operation. */
export function refsIn(v: unknown, out: number[] = []): number[] {
  if (typeof v === "string") {
    const m = v.match(REF);
    if (m) out.push(Number(m[1]));
  } else if (Array.isArray(v)) v.forEach((x) => refsIn(x, out));
  else if (v && typeof v === "object") Object.values(v).forEach((x) => refsIn(x, out));
  return out;
}

/** Replace "$ref:n.path" placeholders with values from earlier results. Missing values are an error. */
export function resolveRefs(v: unknown, results: Map<number, unknown>): unknown {
  if (typeof v === "string") {
    const m = v.match(REF);
    if (!m) return v;
    let cur = results.get(Number(m[1]));
    if (cur === undefined) throw new Error(`operation ${m[1]} has no result to use`);
    for (const k of (m[2] ?? "").split(".").filter(Boolean)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype" || !cur || typeof cur !== "object" || !Object.prototype.hasOwnProperty.call(cur, k)) {
        throw new Error(`result of operation ${m[1]} has no field ${m[2]}`);
      }
      cur = (cur as Record<string, unknown>)[k];
    }
    return cur;
  }
  if (Array.isArray(v)) return v.map((x) => resolveRefs(x, results));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, resolveRefs(x, results)]));
  return v;
}

/** Execution order: by the template's tool order, then in the order the agent staged them. */
export function executionOrder(t: CompiledTemplate, ops: StagedOp[]): number[] {
  const rank = (tool: string) => {
    const i = t.order.indexOf(tool);
    return i === -1 ? t.order.length : i;
  };
  return [...ops].sort((a, b) => rank(a.tool) - rank(b.tool) || a.n - b.n).map((o) => o.n);
}

/** Evaluate the summary and every invariant over the staged operations. Any evaluation error is a violation (fail closed). */
export function evaluateChangeSet(t: CompiledTemplate, mandate: Record<string, number>, ops: StagedOp[]): Evaluation {
  const items = ops.map((o) => ({ n: o.n, tool: o.tool, args: o.args, facts: o.facts }));
  const scope: Record<string, unknown> = { all: items, mandate };
  for (const [g, tool] of Object.entries(t.groups)) scope[g] = items.filter((i) => i.tool === tool);

  const summary: Metric[] = t.summary.map((m, i) => {
    let value: unknown;
    try {
      value = evaluate(t._summary[i]!, scope);
    } catch (e) {
      value = `error: ${e instanceof ExprError ? e.message : String(e)}`;
    }
    return { label: m.label, value, money: m.money };
  });

  const violations: Violation[] = [];
  t.invariants.forEach((inv, i) => {
    try {
      if (!evaluate(t._invariants[i]!, scope)) violations.push({ name: inv.name, message: inv.message ?? inv.name });
    } catch (e) {
      violations.push({ name: inv.name, message: `could not check: ${e instanceof ExprError ? e.message : String(e)}` });
    }
  });

  const order = executionOrder(t, ops);
  const position = new Map(order.map((n, i) => [n, i]));
  for (const o of ops) {
    for (const dep of refsIn(o.args)) {
      if (!position.has(dep)) violations.push({ name: "dependencies", message: `operation ${o.n} uses the result of operation ${dep}, which is not in this change set` });
      else if (position.get(dep)! >= position.get(o.n)!) violations.push({ name: "dependencies", message: `operation ${o.n} uses the result of operation ${dep}, which would run after it` });
    }
  }
  return { summary, violations, order };
}

/** Arguments for an operation's compensation, computed from what was sent and what came back. */
export function compensationFor(t: CompiledTemplate, tool: string, args: Record<string, unknown>, result: unknown): { tool: string; args: Record<string, unknown> } | null {
  const decl = t.compensate[tool];
  const compiled = t._compensate.get(tool);
  if (!decl || !compiled) return null;
  const out: Record<string, unknown> = {};
  for (const [k, c] of compiled) out[k] = evaluate(c, { args, result });
  return { tool: decl.tool, args: out };
}
