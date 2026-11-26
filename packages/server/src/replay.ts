import { decide, newSession, type CompiledPolicy, type Verdict } from "@countersign/core";
import { Store, type DecisionRow } from "./store";

export type ReplayResult = {
  total: number;
  changed: number;
  /** Decisions excluded because they were operational (kill switch, outages), not policy. */
  skipped: number;
  transitions: Record<string, number>;
  examples: { tool: string; from: string; to: string; reason: string }[];
  approvalsPerDay: { before: number; after: number };
  autonomy: { before: number; after: number };
  days: number;
};

/**
 * Replay recorded calls against a candidate policy, in order, with fresh in-memory state.
 * Uses the stored request (what the agent asked for) and the stored facts snapshot, so the
 * result is exactly what the new policy would have decided at the time.
 */
export async function replay(store: Store, policy: CompiledPolicy, sinceMs: number): Promise<ReplayResult> {
  const rows = await store.decisionsSince(sinceMs);
  // Change set operations were decided as staged calls (reviewed with their set); replay them the same way.
  const staged = new Set((await store.query("SELECT decision_id FROM changeset_ops")).map((r) => String(r.decision_id)));
  const sessions = new Map<string, ReturnType<typeof newSession>>();
  const transitions: Record<string, number> = {};
  const examples: ReplayResult["examples"] = [];
  let changed = 0;
  let skipped = 0;
  let approvalsBefore = 0;
  let approvalsAfter = 0;
  let consequentialBefore = 0;
  let consequentialAfter = 0;

  for (const row of rows) {
    // Operational blocks (kill switch, facts outages) are not policy outcomes; don't compare them.
    const oldReasons = JSON.parse(row.reasons_json) as string[];
    if (oldReasons.some((r) => r.startsWith("kill switch") || r.startsWith("could not load facts"))) {
      skipped++;
      continue;
    }
    const state = sessions.get(row.session) ?? newSession();
    sessions.set(row.session, state);
    const args = JSON.parse(row.request_json) as Record<string, unknown>;
    const facts = JSON.parse(row.facts_json) as Record<string, unknown>;
    const d = decide(policy, { tool: row.tool, args }, state, {
      principal: row.principal,
      session: row.session,
      facts,
      now: () => new Date(row.created_at),
      inChangeSet: staged.has(row.id),
    });
    // Apply effects as if the new decision had happened (approvals assumed granted).
    if (d.verdict !== "block") {
      for (const r of d.reservations) state.spent.set(r.key, (state.spent.get(r.key) ?? 0) + r.amount);
      for (const l of d.labels) state.labels.add(l);
    }
    const before = row.verdict as Verdict;
    if (before === "approve") approvalsBefore++;
    if (d.verdict === "approve") approvalsAfter++;
    const consequential = (v: Verdict) => v !== "block";
    if (consequential(before) && before !== "approve") consequentialBefore++;
    if (consequential(d.verdict) && d.verdict !== "approve") consequentialAfter++;
    if (before !== d.verdict) {
      changed++;
      const k = `${before} → ${d.verdict}`;
      transitions[k] = (transitions[k] ?? 0) + 1;
      if (examples.length < 12) examples.push({ tool: row.tool, from: before, to: d.verdict, reason: d.reasons.at(-1) ?? "" });
    }
  }
  const span = rows.length ? (rows.at(-1)!.created_at - rows[0]!.created_at) / 86_400_000 : 0;
  const days = Math.max(1, Math.ceil(span));
  const pct = (n: number) => (rows.length ? Math.round((n / rows.length) * 1000) / 10 : 0);
  return {
    total: rows.length - skipped,
    changed,
    skipped,
    transitions,
    examples,
    approvalsPerDay: { before: Math.round((approvalsBefore / days) * 10) / 10, after: Math.round((approvalsAfter / days) * 10) / 10 },
    autonomy: { before: pct(consequentialBefore), after: pct(consequentialAfter) },
    days,
  };
}

export type { DecisionRow };
