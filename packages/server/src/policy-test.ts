import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { commit, decide, newSession, type CompiledPolicy } from "@countersign/core";

/**
 * Policy unit tests, run in CI with `countersign test`.
 *
 *   - name: refunds above the daily budget are blocked
 *     principal: support-agent
 *     calls:
 *       - { tool: payments::refund.create, args: { amount: 120000 }, expect: allow }
 *       - { tool: payments::refund.create, args: { amount: 50000 }, expect: block, reason: budget }
 */
const caseSchema = z.object({
  name: z.string(),
  principal: z.string().default("agent"),
  session: z.string().default("test-session"),
  now: z.string().optional(),
  calls: z.array(
    z.object({
      tool: z.string(),
      args: z.record(z.string(), z.unknown()).default({}),
      facts: z.record(z.string(), z.unknown()).optional(),
      expect: z.enum(["allow", "approve", "block", "override"]),
      reason: z.string().optional(),
    }),
  ),
});

export type TestReport = { passed: number; failed: { name: string; step: number; expected: string; got: string; reasons: string[] }[] };

export function runPolicyTests(policy: CompiledPolicy, casesPath: string): TestReport {
  const cases = z.array(caseSchema).parse(parseYaml(readFileSync(casesPath, "utf8")));
  const report: TestReport = { passed: 0, failed: [] };
  for (const c of cases) {
    const state = newSession();
    const now = c.now ? new Date(c.now) : new Date("2026-01-01T12:00:00Z");
    let ok = true;
    c.calls.forEach((call, i) => {
      if (!ok) return;
      const ctx = { principal: c.principal, session: c.session, facts: call.facts, now: () => now };
      const d = decide(policy, call, state, ctx);
      const reasonOk = !call.reason || d.reasons.some((r) => r.toLowerCase().includes(call.reason!.toLowerCase()));
      if (d.verdict !== call.expect || !reasonOk) {
        ok = false;
        report.failed.push({ name: c.name, step: i + 1, expected: call.expect + (call.reason ? ` (${call.reason})` : ""), got: d.verdict, reasons: d.reasons });
      }
      commit(policy, call, d, state, ctx);
    });
    if (ok) report.passed++;
  }
  return report;
}
