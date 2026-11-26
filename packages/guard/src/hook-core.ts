/**
 * The decision shared by every agent adapter (Claude Code, Gemini CLI, Antigravity CLI, OpenClaw, MCP).
 *
 * Adapters translate their agent's event into a call, ask `preCall`, and translate the outcome back.
 * Outcomes:
 *   silent   allowed by policy: say nothing, so the agent's own permission rules still apply
 *   allow    a person approved it (on their phone): let it run
 *   ask      needs a person and this agent can show its own prompt
 *   deny     blocked, or needs a person and there is no way to ask; `reason` tells the agent why
 */
import { randomBytes } from "node:crypto";
import { audit, commitRan, evaluate, loadPolicy, loadSession, summarize } from "./guard";
import type { Action } from "./actions";
import { effectiveConfig } from "./config";
import { askOnPhone } from "./phone";
import { syncToCloud } from "./cloud";

export type Call = { tool: string; input: Record<string, unknown>; cwd: string; session: string; agent: string };
export type Outcome = { kind: "silent" | "allow" | "ask" | "deny"; reason: string };

const QUIET = /^(shell::exec|fs::read|net::fetch|agent::)/;
const quiet = (actions: Action[]) => actions.every((a) => QUIET.test(a.tool));

export async function preCall(call: Call, opts: { canAsk: boolean }): Promise<Outcome> {
  if (process.env.COUNTERSIGN_GUARD === "off") return { kind: "silent", reason: "" };
  const summary = summarize(call.tool, call.input);
  try {
    const { policy } = loadPolicy(call.cwd);
    const r = evaluate(policy, call, loadSession(call.session));
    const actions = r.actions.map((a) => a.tool);
    if (r.verdict !== "allow" || !quiet(r.actions)) {
      audit({ kind: "decision", agent: call.agent, session: call.session, tool: call.tool, verdict: r.verdict, reasons: r.reasons, summary, actions, brief: r.brief });
    }
    const cfg = effectiveConfig();
    // A block or an ask already stops the agent, so those can wait a little longer for a slow dashboard. Anything
    // that doesn't get through stays queued and goes with the next sync.
    const sync = (ms = 3000) => (cfg.cloud ? syncToCloud({ timeoutMs: ms }) : Promise.resolve());

    if (r.verdict === "block") {
      await sync();
      const why = r.reasons[0] ?? "blocked by policy";
      return { kind: "deny", reason: `Countersign blocked this: ${why}.${r.remedy && r.remedy.message !== why ? ` ${r.remedy.message}` : ""}` };
    }
    if (r.verdict === "approve") {
      const why = r.reasons.join("; ");
      if (cfg.phone) {
        const answer = await askOnPhone(cfg.phone, {
          id: randomBytes(6).toString("hex"),
          title: `${call.agent}: needs your OK`,
          message: cfg.phone.send_details ? `${r.reasons.join("\n")}\n\n${summary}` : r.reasons.join("\n"),
        });
        if (answer === "approve" || answer === "deny") {
          const ok = answer === "approve";
          audit({ kind: "phone", agent: call.agent, session: call.session, tool: call.tool, verdict: ok ? "allow" : "block", reasons: [`${ok ? "Approved" : "Declined"} on the phone`], summary, actions, brief: [`${ok ? "Approved" : "Declined"} on the phone: ${r.brief[0] ?? ""}`] });
          await sync();
          return ok
            ? { kind: "allow", reason: "Approved on the user's phone through Countersign" }
            : { kind: "deny", reason: `Countersign: the user declined this on their phone (${r.reasons[0]}). Don't retry it; ask what they want instead.` };
        }
      }
      await sync();
      if (opts.canAsk) return { kind: "ask", reason: `Countersign needs your OK: ${why}` };
      return {
        kind: "deny",
        reason: `Countersign: this needs the user's OK (${why}), and this agent can't show an approval prompt. Ask the user to run it themselves, or to turn on phone approvals with "countersign-guard phone".`,
      };
    }
    if (cfg.cloud && !quiet(r.actions)) await sync(1500);
    return { kind: "silent", reason: "" };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // Never fail open: hand it to a person if we can, otherwise refuse.
    return opts.canAsk
      ? { kind: "ask", reason: `Countersign couldn't check this call (${msg.slice(0, 200)}). Approve only if you're sure.` }
      : { kind: "deny", reason: `Countersign couldn't check this call (${msg.slice(0, 200)}), so it didn't run.` };
  }
}

/** After a call ran: spend budgets and add labels. Never throws. */
export function postCall(call: Call) {
  if (process.env.COUNTERSIGN_GUARD === "off") return;
  try {
    commitRan(loadPolicy(call.cwd).policy, call);
  } catch {
    /* nothing to undo */
  }
}
