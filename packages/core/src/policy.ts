import { z } from "zod";
import { compile, ExprError, type Compiled } from "./expr";
import { changeSetTemplateSchema, compileTemplate, type CompiledTemplate } from "./changeset";

/**
 * Policy file format (YAML or JSON). Rules are data plus small, side-effect-free expressions
 * (see expr.ts), so a policy can never execute code or call a model.
 */

const numberMap = z.record(z.string().min(1), z.number().finite());

/** How far a tool's arguments travel. Undeclared tools are treated as third_party (deny-by-default for egress). */
export const SINKS = ["internal", "tenant", "third_party", "public"] as const;
export type Sink = (typeof SINKS)[number];
export const sinkRank = (s: Sink) => SINKS.indexOf(s);

const budgetSchema = z
  .object({
    field: z.string().min(1),
    limit: z.number().finite().nonnegative(),
    per: z.enum(["session", "hour", "day"]).default("day"),
    /** What the budget is counted against. "args.customer" counts per customer, "principal" per human/agent identity. */
    key: z.array(z.string().min(1)).default([]),
  })
  .strict();

const guardSchema = z
  .object({
    expr: z.string().min(1),
    message: z.string().min(1),
    /** What to tell the agent so it can recover. */
    remedy: z.string().optional(),
  })
  .strict();

const factSchema = z
  .object({
    /** Name of a resolver configured on the server (e.g. "orders.get"). */
    resolver: z.string().min(1),
    /** Arguments for the resolver, as expressions over args, e.g. { id: "args.order_id" }. */
    with: z.record(z.string(), z.string()).default({}),
  })
  .strict();

export const toolRuleSchema = z
  .object({
    deny: z.boolean().optional(),
    sink: z.enum(SINKS).optional(),
    /** Back-compat alias for sink: third_party. */
    outbound: z.boolean().optional(),
    max: numberMap.optional(),
    /** One budget (legacy) or several. */
    budget: budgetSchema.optional(),
    budgets: z.array(budgetSchema).optional(),
    approve_above: numberMap.optional(),
    approve: z.enum(["always", "never"]).optional(),
    two_person: z.boolean().optional(),
    /** Field the approver must type to confirm (e.g. "amount"). */
    confirm_field: z.string().optional(),
    /** Money fields in integer minor units (cents/paise). Shown and typed as major units by approvers. */
    money: z.array(z.string().min(1)).optional(),
    /**
     * Destination-scoped egress: when the session is tainted, this tool may still run if the
     * expression holds, e.g. replying only to the verified customer: "args.to == facts.customer.email".
     */
    tainted_allow_if: z.string().optional(),
    /** Fields recomputed server-side. Either a list (functions registered in code) or field -> expression. */
    recompute: z.union([z.array(z.string().min(1)), z.record(z.string().min(1), z.string().min(1))]).optional(),
    guards: z.array(guardSchema).optional(),
    facts: z.record(z.string().min(1), factSchema).optional(),
    /** Labels this tool's output adds to the session. */
    labels: z.array(z.string().min(1)).optional(),
    /** This tool may only run as part of an approved change set, never as a single call. */
    changeset_only: z.boolean().optional(),
    /** Fail mode if Countersign itself errors while deciding. */
    fail: z.enum(["closed", "open"]).default("closed"),
  })
  .strict();

export const policySchema = z
  .object({
    version: z.number().int().positive().optional(),
    default: z.enum(["allow", "deny"]).default("deny"),
    allow: z.array(z.string().min(1)).default([]),
    tools: z.record(z.string().min(1), toolRuleSchema).default({}),
    labels: z.record(z.string().min(1), z.union([z.string(), z.array(z.string())])).default({}),
    /** If the session carries ALL of these labels, tools whose sink is third_party or public are blocked. */
    block_outbound_when: z.array(z.string().min(1)).default([]),
    /** Max approval requests per session before it is suspended. */
    max_approvals_per_session: z.number().int().positive().default(10),
    /** Change set templates: staged multi-step operations reviewed and committed as one (see changeset.ts). */
    changesets: z.record(z.string().regex(/^[a-z][a-z0-9_]{0,40}$/), changeSetTemplateSchema).default({}),
  })
  .strict();

export type ToolRule = z.infer<typeof toolRuleSchema>;
export type Budget = z.infer<typeof budgetSchema>;
export type Policy = z.infer<typeof policySchema>;
export type PolicyInput = z.input<typeof policySchema>;
export type PolicyError = { path: string; message: string };

/** A policy with its expressions compiled once. */
export type CompiledPolicy = Policy & {
  _guards: Map<string, Compiled[]>;
  _taintedAllow: Map<string, Compiled>;
  _recompute: Map<string, Map<string, Compiled>>;
  _facts: Map<string, Map<string, Map<string, Compiled>>>;
  _changesets: Map<string, CompiledTemplate>;
};

export function parsePolicy(input: unknown): { ok: true; policy: CompiledPolicy } | { ok: false; errors: PolicyError[] } {
  const res = policySchema.safeParse(input);
  if (!res.success) {
    return { ok: false, errors: res.error.issues.map((i) => ({ path: i.path.join(".") || "(root)", message: i.message })) };
  }
  const p = res.data;
  const errors: PolicyError[] = [];
  const guards = new Map<string, Compiled[]>();
  const taintedAllow = new Map<string, Compiled>();
  const recompute = new Map<string, Map<string, Compiled>>();
  const facts = new Map<string, Map<string, Map<string, Compiled>>>();
  const tryCompile = (path: string, src: string): Compiled | null => {
    try {
      return compile(src);
    } catch (e) {
      errors.push({ path, message: e instanceof ExprError ? e.message : String(e) });
      return null;
    }
  };
  for (const [tool, rule] of Object.entries(p.tools)) {
    if (rule.guards) guards.set(tool, rule.guards.map((g, i) => tryCompile(`tools.${tool}.guards.${i}`, g.expr)).filter(Boolean) as Compiled[]);
    if (rule.tainted_allow_if) {
      const c = tryCompile(`tools.${tool}.tainted_allow_if`, rule.tainted_allow_if);
      if (c) taintedAllow.set(tool, c);
    }
    if (rule.recompute && !Array.isArray(rule.recompute)) {
      const m = new Map<string, Compiled>();
      for (const [f, src] of Object.entries(rule.recompute)) {
        const c = tryCompile(`tools.${tool}.recompute.${f}`, src);
        if (c) m.set(f, c);
      }
      recompute.set(tool, m);
    }
    if (rule.facts) {
      const m = new Map<string, Map<string, Compiled>>();
      for (const [name, f] of Object.entries(rule.facts)) {
        const w = new Map<string, Compiled>();
        for (const [k, src] of Object.entries(f.with)) {
          const c = tryCompile(`tools.${tool}.facts.${name}.with.${k}`, src);
          if (c) w.set(k, c);
        }
        m.set(name, w);
      }
      facts.set(tool, m);
    }
  }
  const changesets = new Map<string, CompiledTemplate>();
  for (const [name, t] of Object.entries(p.changesets)) {
    changesets.set(name, compileTemplate(name, t, (path, message) => errors.push({ path, message })));
    for (const tool of [...t.operations, ...Object.values(t.compensate).map((c) => c.tool)]) {
      if (!p.tools[tool] && !p.allow.includes(tool)) errors.push({ path: `changesets.${name}`, message: `${tool} needs a rule under tools (or an allow entry)` });
    }
  }
  if (errors.length) return { ok: false, errors };
  return { ok: true, policy: Object.assign(p, { _guards: guards, _taintedAllow: taintedAllow, _recompute: recompute, _facts: facts, _changesets: changesets }) };
}

/** Version of the decision engine. Recorded with every decision, because the same policy can behave differently under a new engine. */
export const ENGINE_VERSION = "0.2.0";

export function sinkOf(rule: ToolRule | undefined): Sink {
  if (!rule) return "third_party";
  if (rule.sink) return rule.sink;
  if (rule.outbound) return "third_party";
  return "internal";
}

export function budgetsOf(rule: ToolRule | undefined): Budget[] {
  if (!rule) return [];
  return [...(rule.budget ? [rule.budget] : []), ...(rule.budgets ?? [])];
}
