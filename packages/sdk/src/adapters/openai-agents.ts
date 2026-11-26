/**
 * @countersign/sdk/openai-agents: Countersign for the OpenAI Agents SDK (@openai/agents).
 *
 *   const refund = countersignTool(session, {
 *     name: "payments::refund.create",
 *     description: "Refund an order",
 *     parameters: z.object({ order_id: z.string(), amount: z.number() }),
 *     execute: (args) => payments.refund(args),
 *   });
 *   const agent = new Agent({ name: "support", tools: [refund] });
 *
 * Blocked, pending, denied and expired calls come back to the model as a short JSON string
 * ({ status, message, remedy?, approval_url? }) instead of an exception, so the agent can tell the user.
 */
import { tool, type FunctionTool, type RunContext, type Tool } from "@openai/agents";
import type { z } from "zod";
import type { GuardOptions, Session } from "../index";
import { describeForModel, modelToolName } from "./shared";

type AnyObjectSchema = z.ZodObject<z.ZodRawShape>;

export type CountersignToolOptions<P extends AnyObjectSchema, R, C = unknown> = GuardOptions & {
  /** The Countersign tool id your policy matches on, e.g. "payments::refund.create". */
  name: string;
  /** Model-visible function name. Defaults to `name` with unsupported characters replaced by "_". */
  toolName?: string;
  description: string;
  parameters: P;
  /** Receives the canonical arguments Countersign approved (possibly corrected), not the raw model output. */
  execute: (args: z.infer<P>, context?: RunContext<C>) => R | Promise<R>;
};

/** An @openai/agents function tool whose every call is decided by Countersign before it runs. */
export function countersignTool<P extends AnyObjectSchema, R, C = unknown>(
  session: Session,
  opts: CountersignToolOptions<P, R, C>,
): FunctionTool<C, P, R | string> {
  const { name, toolName, description, parameters, execute, ...guardOpts } = opts;
  // tool()'s option type is a conditional over the schema; it does not resolve for a generic P.
  const make = tool as unknown as (o: {
    name: string;
    description: string;
    parameters: P;
    strict: true;
    execute: (input: z.infer<P>, context?: RunContext<C>) => Promise<R | string>;
  }) => FunctionTool<C, P, R | string>;
  return make({
    name: toolName ?? modelToolName(name),
    description,
    parameters,
    strict: true,
    execute: async (input, context) => {
      const run = session.guard<z.infer<P> & Record<string, unknown>, R>(name, (args) => execute(args, context), guardOpts);
      const g = await run(input as z.infer<P> & Record<string, unknown>);
      return g.status === "ok" ? g.result : describeForModel(g);
    },
  });
}

/**
 * Put Countersign in front of function tools you already have (built with `tool()` or by hand).
 *
 * The wrapper replaces `invoke`: it parses the model's JSON arguments, asks Countersign, and only
 * then calls the original `invoke` with the canonical (possibly corrected) arguments. Non-function
 * tools (hosted, computer, shell, apply_patch) run outside your process and are returned unchanged.
 *
 * Caveat: the original tool's own error handler turns thrown errors into a result string, so a
 * failure inside it is committed to Countersign as a success. Use `countersignTool` when you need
 * exact outcome reporting.
 *
 * @param nameFor maps the model-visible tool name to the Countersign tool id (default: same name).
 */
export function protectTools<T extends Tool<any>[]>(session: Session, tools: T, nameFor: (toolName: string) => string = (n) => n, opts: GuardOptions = {}): T {
  return tools.map((t) => (t.type === "function" ? protectFunctionTool(session, t, nameFor(t.name), opts) : t)) as T;
}

export function protectFunctionTool<C, P extends FunctionTool<C, any, any>>(session: Session, t: P, countersignName: string, opts: GuardOptions = {}): P {
  const original = t.invoke;
  const invoke: FunctionTool<C, any, any>["invoke"] = async (runContext, input, details) => {
    let args: unknown;
    try {
      args = input === "" ? {} : JSON.parse(input);
    } catch {
      args = undefined;
    }
    if (!args || typeof args !== "object" || Array.isArray(args)) {
      return describeForModel({ status: "blocked", reason: "Countersign needs the tool arguments as a JSON object, so this call did not run." });
    }
    const run = session.guard<Record<string, unknown>, unknown>(countersignName, (approved) => original(runContext, JSON.stringify(approved), details), opts);
    const g = await run(args as Record<string, unknown>);
    return g.status === "ok" ? g.result : describeForModel(g);
  };
  // Spread keeps needsApproval, guardrails, timeouts and the SDK's symbol-keyed internals.
  return { ...t, invoke };
}
