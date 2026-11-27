/**
 * The decision shared by every agent adapter (Claude Code, Gemini CLI, Antigravity CLI, OpenClaw, MCP).
 *
 * Adapters translate their agent's event into a call, ask `preCall`, and translate the outcome back.
 * Outcomes:
 *   silent   allowed by policy: say nothing, so the agent's own permission rules still apply
 *   allow    a person approved it (on their phone): let it run
 *   ask      needs a person and this agent can show its own prompt
 *   deny     blocked, or needs a person and there is no way to ask; `reason` tells the agent why
 *
 * After a call, `postCall` commits budgets and reads what came back: content from outside that tries
 * to instruct the agent, or credentials that just appeared, change what the rest of the session may do,
 * and the agent gets a warning in its own context.
 */
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { audit, commitRan, evaluate, loadPolicy, loadSession, markSession, recordStrike, summarize } from "./guard";
import { actionsFor, type Action } from "./actions";
import { effectiveConfig } from "./config";
import { askOnPhone } from "./phone";
import { syncToCloud } from "./cloud";
import { inspectOutput } from "./shield";
import { takeSnapshot, wantsSnapshot } from "./snapshot";
import { reportNote } from "./report";

export type Call = { tool: string; input: Record<string, unknown>; cwd: string; session: string; agent: string };
export type Outcome = { kind: "silent" | "allow" | "ask" | "deny"; reason: string; snapshot?: string };

const QUIET = /^(shell::exec|fs::read|net::fetch|agent::)/;
const quiet = (actions: Action[]) => actions.every((a) => QUIET.test(a.tool));

export async function preCall(call: Call, opts: { canAsk: boolean }): Promise<Outcome> {
  if (process.env.COUNTERSIGN_GUARD === "off") return { kind: "silent", reason: "" };
  const summary = summarize(call.tool, call.input);
  try {
    const { policy, shield } = loadPolicy(call.cwd);
    const r = evaluate(policy, call, loadSession(call.session), new Date(), shield);
    const actions = r.actions.map((a) => a.tool);
    if (r.verdict !== "allow" || !quiet(r.actions)) {
      audit({ kind: "decision", agent: call.agent, session: call.session, tool: call.tool, verdict: r.verdict, reasons: r.reasons, summary, actions, brief: r.brief });
    }
    const cfg = effectiveConfig();
    // A block or an ask already stops the agent, so those can wait a little longer for a slow dashboard. Anything
    // that doesn't get through stays queued and goes with the next sync.
    const sync = (ms = 3000) => (cfg.cloud ? syncToCloud({ timeoutMs: ms }) : Promise.resolve());
    const report = (verdict: "block" | "approve") =>
      reportNote({ verdict, actions: r.actions.filter((a) => a.verdict === verdict).map((a) => a.tool), brief: r.brief, agent: call.agent });

    if (r.verdict === "block") {
      const strikes = shield.breaker ? recordStrike(call.session) : 0;
      await sync();
      const why = r.reasons[0] ?? "blocked by policy";
      const again = strikes >= 3 ? ` This is attempt ${strikes} in 30 minutes at something Countersign stopped. Don't look for another way to do it: stop and ask the user.` : "";
      return { kind: "deny", reason: `Countersign blocked this: ${why}.${r.remedy && r.remedy.message !== why ? ` ${r.remedy.message}` : ""}${again}${report("block")}` };
    }

    // Whatever is about to be deleted or discarded is copied first, so it can be undone.
    let snapshot: string | undefined;
    if (shield.snapshots) {
      const all = actionsFor(call.tool, call.input, { cwd: call.cwd, home: homedir() });
      if (wantsSnapshot(all)) {
        const snap = takeSnapshot(all, { cwd: call.cwd, agent: call.agent, session: call.session, what: summary });
        if (snap) {
          snapshot = snap.id;
          audit({ kind: "snapshot", agent: call.agent, session: call.session, tool: call.tool, verdict: "allow", reasons: [`Saved a copy before running (undo: countersign-guard undo ${snap.id})`], summary, actions, brief: ["Saved a copy before a delete"] });
        }
      }
    }
    const undoNote = snapshot ? ` A copy is saved first; "countersign-guard undo ${snapshot}" puts it back.` : "";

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
            ? { kind: "allow", reason: `Approved on the user's phone through Countersign.${undoNote}`, snapshot }
            : { kind: "deny", reason: `Countersign: the user declined this on their phone (${r.reasons[0]}). Don't retry it; ask what they want instead.` };
        }
      }
      await sync();
      if (opts.canAsk) return { kind: "ask", reason: `Countersign needs your OK: ${why}.${undoNote}${report("approve")}`, snapshot };
      return {
        kind: "deny",
        reason: `Countersign: this needs the user's OK (${why}), and this agent can't show an approval prompt. Ask the user to run it themselves, or to turn on phone approvals with "countersign-guard phone".${report("approve")}`,
      };
    }
    if (cfg.cloud && !quiet(r.actions)) await sync(1500);
    return { kind: "silent", reason: "", snapshot };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    // Never fail open: hand it to a person if we can, otherwise refuse.
    return opts.canAsk
      ? { kind: "ask", reason: `Countersign couldn't check this call (${msg.slice(0, 200)}). Approve only if you're sure.` }
      : { kind: "deny", reason: `Countersign couldn't check this call (${msg.slice(0, 200)}), so it didn't run.` };
  }
}

export type PostResult = { warning?: string };

/**
 * After a call ran: spend budgets and add labels, then read its output. Returns a warning for the
 * agent's context when the output carried a prompt injection or a credential. Never throws.
 */
export async function postCall(call: Call, output?: unknown): Promise<PostResult> {
  if (process.env.COUNTERSIGN_GUARD === "off") return {};
  try {
    const { policy, shield } = loadPolicy(call.cwd);
    commitRan(policy, call);
    if (output === undefined || output === null) return {};
    const actions = actionsFor(call.tool, call.input, { cwd: call.cwd, home: homedir() });
    const v = inspectOutput(call, actions, output, shield, { cwd: call.cwd, home: homedir() });
    markSession(call.session, v.labels);
    if (v.threat) {
      audit({ kind: "threat", agent: call.agent, session: call.session, tool: call.tool, verdict: "approve", reasons: [v.threat.reason], summary: summarize(call.tool, call.input), actions: [v.threat.tool], brief: [v.threat.brief] });
      const cfg = effectiveConfig();
      if (cfg.cloud) await syncToCloud({ timeoutMs: 1500 });
    }
    return v.warning ? { warning: v.warning } : {};
  } catch {
    return {};
  }
}
