/**
 * Claude Code hook adapter (PreToolUse and PostToolUse).
 *
 * PreToolUse: block -> "deny" (the reason goes back to Claude so it can change course),
 * approve -> "ask" (Claude Code shows its own approval prompt with our reason), allow -> no output,
 * so Claude Code's normal permission rules still apply. The guard only ever narrows what can run.
 *
 * PostToolUse: the call ran, so its effects are committed (budget spend, "has read secrets" labels).
 */
import { audit, commitRan, evaluate, loadPolicy, loadSession, summarize } from "./guard";
import type { Action } from "./actions";

type HookInput = {
  hook_event_name?: string;
  session_id?: string;
  cwd?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_use_id?: string;
};

export type HookOutput = { stdout: string; exitCode: number };

const QUIET = /^(shell::exec|fs::read|net::fetch|agent::)/;
const quiet = (actions: Action[]) => actions.every((a) => QUIET.test(a.tool) || (/::/.test(a.tool) && actions.length === 1 && !/::(delete|send|pay|share|write|destructive|change|publish|push|upload)/.test(a.tool)));

function out(decision: "deny" | "ask", reason: string): HookOutput {
  return {
    stdout: JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: decision, permissionDecisionReason: reason } }),
    exitCode: 0,
  };
}

export function handleClaudeCodeHook(raw: string, agent = "claude-code"): HookOutput {
  if (process.env.COUNTERSIGN_GUARD === "off") return { stdout: "", exitCode: 0 };
  let input: HookInput;
  try {
    input = JSON.parse(raw) as HookInput;
  } catch {
    return { stdout: "", exitCode: 0 };
  }
  const call = {
    tool: input.tool_name ?? "",
    input: input.tool_input ?? {},
    cwd: input.cwd ?? process.cwd(),
    session: input.session_id ?? "default",
    agent,
  };
  const summary = summarize(call.tool, call.input);

  try {
    const { policy } = loadPolicy(call.cwd);

    if (input.hook_event_name === "PostToolUse") {
      commitRan(policy, call);
      return { stdout: "", exitCode: 0 };
    }

    const r = evaluate(policy, call, loadSession(call.session));
    if (r.verdict !== "allow" || !quiet(r.actions)) {
      audit({ kind: "decision", agent, session: call.session, tool: call.tool, verdict: r.verdict, reasons: r.reasons, summary });
    }
    if (r.verdict === "block") {
      const why = r.reasons[0] ?? "blocked by policy";
      return out("deny", `Countersign blocked this: ${why}.${r.remedy && r.remedy.message !== why ? ` ${r.remedy.message}` : ""}`);
    }
    if (r.verdict === "approve") {
      return out("ask", `Countersign needs your OK: ${r.reasons.join("; ")}`);
    }
    return { stdout: "", exitCode: 0 };
  } catch (e) {
    // Never fail open on an error: hand the decision to the person.
    const msg = e instanceof Error ? e.message : String(e);
    if (input.hook_event_name === "PostToolUse") return { stdout: "", exitCode: 0 };
    return out("ask", `Countersign couldn't check this call (${msg.slice(0, 200)}). Approve only if you're sure.`);
  }
}
