/**
 * Claude Code hook adapter (PreToolUse and PostToolUse).
 *
 * Block -> "deny" (the reason goes back to Claude so it can change course). Needs a person -> "ask"
 * (Claude Code shows its own prompt with our reason), or the phone if set up. Allowed -> no output, so
 * Claude Code's normal permission rules still apply: the guard only ever narrows what can run.
 */
import { postCall, preCall } from "./hook-core";

type HookInput = { hook_event_name?: string; session_id?: string; cwd?: string; tool_name?: string; tool_input?: Record<string, unknown>; tool_response?: unknown };
export type HookOutput = { stdout: string; exitCode: number };

export async function handleClaudeCodeHook(raw: string, agent = "claude-code"): Promise<HookOutput> {
  let input: HookInput;
  try {
    input = JSON.parse(raw) as HookInput;
  } catch {
    return { stdout: "", exitCode: 0 };
  }
  const call = { tool: input.tool_name ?? "", input: input.tool_input ?? {}, cwd: input.cwd ?? process.cwd(), session: input.session_id ?? "default", agent };
  if (input.hook_event_name === "PostToolUse") {
    // A warning about what the tool returned goes straight into Claude's context, next to the output itself.
    const r = await postCall(call, input.tool_response);
    if (!r.warning) return { stdout: "", exitCode: 0 };
    return { stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PostToolUse", additionalContext: r.warning } }), exitCode: 0 };
  }
  const o = await preCall(call, { canAsk: true });
  if (o.kind === "silent") return { stdout: "", exitCode: 0 };
  return {
    stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: o.kind, permissionDecisionReason: o.reason } }),
    exitCode: 0,
  };
}
