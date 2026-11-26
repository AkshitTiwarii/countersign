/**
 * @countersign/sdk/langgraph: Countersign for LangChain tools and LangGraph graphs.
 *
 *   const session = cs.session(threadId);   // keep the session id stable per thread
 *   const refund = countersignLangChainTool(session, {
 *     name: "payments::refund.create",
 *     description: "Refund an order",
 *     schema: z.object({ order_id: z.string(), amount: z.number() }),
 *     func: (args) => payments.refund(args),
 *   });
 *
 * When a call needs a person, the tool calls LangGraph's `interrupt()` with
 * { type: "countersign_approval", decision_id, approval_url, message }. Approve on the Countersign
 * page, then resume with `new Command({ resume: true })`. The resume value is only a signal to look
 * again: Countersign's own status decides, and the tool runs only once the decision is "ready".
 */
import { tool, type DynamicStructuredTool, type ToolRunnableConfig } from "@langchain/core/tools";
import { interrupt } from "@langchain/langgraph";
import type { z } from "zod";
import type { GuardOptions, Guarded, Session } from "../index";
import { describeForModel, hash53, modelToolName, stableStringify } from "./shared";

type AnyObjectSchema = z.ZodObject<z.ZodRawShape>;

/** The value passed to `interrupt()` when a call is waiting for a person. */
export type CountersignInterrupt = {
  type: "countersign_approval";
  tool: string;
  decision_id: string;
  approval_url: string;
  message: string;
};

export type ApprovalMode =
  /** Pause the graph with interrupt() and continue after a resume (default; needs a checkpointer). */
  | "interrupt"
  /** Hand { status: "pending_approval" } back to the model. */
  | "return"
  /** Block inside the tool, polling until a person decides. */
  | "wait";

export type InterruptOptions = Omit<GuardOptions, "onApproval"> & { approval?: ApprovalMode };

/**
 * The approval-aware call behind `countersignLangChainTool`, usable directly in your own graph nodes.
 *
 * LangGraph re-runs a node from the start on resume, so every call carries an idempotency key
 * (the tool call id when there is one, otherwise a hash of the arguments): the re-run gets the
 * original decision back instead of opening a second approval.
 */
export function withApprovalInterrupt<A extends Record<string, unknown>, R>(
  session: Session,
  name: string,
  fn: (args: A) => Promise<R> | R,
  opts: InterruptOptions = {},
) {
  const { approval = "interrupt", ...guardOpts } = opts;
  return async (args: A, config?: ToolRunnableConfig): Promise<Guarded<R>> => {
    if (approval !== "interrupt") return session.guard(name, fn, { ...guardOpts, onApproval: approval })(args);

    const key = guardOpts.idempotencyKey?.(args) ?? idempotencyKey(name, args, config);
    const withKey: GuardOptions = { ...guardOpts, idempotencyKey: () => key };

    const first = await session.guard(name, fn, { ...withKey, onApproval: "return" })(args);
    if (first.status !== "pending_approval") return first;

    // First pass: throws GraphInterrupt and the graph pauses. On resume: returns the resume value.
    interrupt<CountersignInterrupt>({
      type: "countersign_approval",
      tool: name,
      decision_id: first.decision_id,
      approval_url: first.approval_url,
      message: first.message,
    });

    // Resumed. Same key, same decision: poll until a person has decided, then run and commit.
    return session.guard(name, fn, { ...withKey, onApproval: "wait" })(args);
  };
}

function idempotencyKey(name: string, args: Record<string, unknown>, config?: ToolRunnableConfig) {
  const callId = config?.toolCall?.id;
  return callId ? `lg:call:${callId}`.slice(0, 200) : `lg:args:${hash53(`${name}\n${stableStringify(args)}`)}`;
}

export type CountersignLangChainToolOptions<S extends AnyObjectSchema, R> = InterruptOptions & {
  /** The Countersign tool id your policy matches on, e.g. "payments::refund.create". */
  name: string;
  /** Model-visible tool name. Defaults to `name` with unsupported characters replaced by "_". */
  toolName?: string;
  description: string;
  schema: S;
  /** Receives the canonical arguments Countersign approved (possibly corrected), not the raw model output. */
  func: (args: z.output<S>, config?: ToolRunnableConfig) => R | Promise<R>;
};

/** A LangChain tool (works in LangGraph's ToolNode and createReactAgent) checked by Countersign before it runs. */
export function countersignLangChainTool<S extends AnyObjectSchema, R>(
  session: Session,
  opts: CountersignLangChainToolOptions<S, R>,
): DynamicStructuredTool<S, z.output<S>, z.input<S>, R | string> {
  const { name, toolName, description, schema, func, ...rest } = opts;
  type Args = z.output<S> & Record<string, unknown>;
  // tool()'s overloads are picked from the concrete schema type; they do not resolve for a generic S.
  const make = tool as unknown as (
    f: (input: z.output<S>, config?: ToolRunnableConfig) => Promise<R | string>,
    fields: { name: string; description: string; schema: S },
  ) => DynamicStructuredTool<S, z.output<S>, z.input<S>, R | string>;

  return make(
    async (input, config) => {
      const call = withApprovalInterrupt<Args, R>(session, name, (args) => func(args, config), rest);
      const g = await call(input as Args, config);
      return g.status === "ok" ? g.result : describeForModel(g);
    },
    { name: toolName ?? modelToolName(name), description, schema },
  );
}
