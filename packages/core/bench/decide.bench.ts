// Micro-benchmark: p50/p99 latency of a single policy decision.
import { decide, newSession, parsePolicy } from "../src/index";

const r = parsePolicy({
  allow: ["orders.lookup"],
  tools: {
    "refund.create": { max: { amount: 500 }, budget: { field: "amount", limit: 1e12, per: "day" }, approve_above: { amount: 200 } },
    "email.send": { outbound: true },
  },
  labels: { "web.fetch": "untrusted_input" },
  block_outbound_when: ["untrusted_input", "customer_pii"],
});
if (!r.ok) throw new Error("bad policy");
const policy = r.policy;
const state = newSession();
const N = 200_000;
const samples = new Float64Array(N);

for (let i = 0; i < N; i++) {
  const t0 = performance.now();
  decide(policy, { tool: i % 2 ? "refund.create" : "email.send", args: { amount: i % 700, to: "x" } }, state);
  samples[i] = performance.now() - t0;
}
samples.sort();
const pct = (p: number) => samples[Math.floor((N - 1) * p)]!;
console.log(`decide() over ${N.toLocaleString()} calls — p50 ${(pct(0.5) * 1000).toFixed(1)} µs · p99 ${(pct(0.99) * 1000).toFixed(1)} µs · max ${(pct(1) * 1000).toFixed(1)} µs`);
