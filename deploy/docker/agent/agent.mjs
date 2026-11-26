// Example agent for the Docker boundary demo. No dependencies: plain Node 22.
// It proves three things from inside the agent container:
//   1. Countersign is reachable (and answers policy decisions with the agent's token).
//   2. The internet is NOT reachable directly (DNS, HTTPS by name, and raw TCP by IP all fail).
//   3. The agent holds no upstream credentials, so there is nothing to leak or misuse.
import dns from "node:dns/promises";
import net from "node:net";

const URL_ = process.env.COUNTERSIGN_URL ?? "http://countersign:7070";
const TOKEN = process.env.COUNTERSIGN_AGENT_TOKEN ?? "";
let failures = 0;
const pass = (m) => console.log(`PASS  ${m}`);
const fail = (m) => { failures++; console.log(`FAIL  ${m}`); };
const why = (e) => (e?.cause?.code ?? e?.code ?? e?.name ?? "") + (e?.cause?.message || e?.message ? ` (${e?.cause?.message ?? e?.message})` : "");

console.log(`agent: COUNTERSIGN_URL=${URL_}\n`);

// 1a. Countersign health.
try {
  const r = await fetch(`${URL_}/healthz`, { signal: AbortSignal.timeout(5000) });
  const body = await r.json();
  r.ok ? pass(`countersign reachable: GET /healthz -> ${r.status} ${JSON.stringify(body)}`) : fail(`GET /healthz -> ${r.status}`);
} catch (e) {
  fail(`countersign unreachable: ${why(e)}`);
}

// 1b. Policy decisions through the only door.
async function decide(tool, args) {
  const r = await fetch(`${URL_}/v1/decide`, {
    method: "POST",
    headers: { authorization: `Bearer ${TOKEN}`, "content-type": "application/json" },
    body: JSON.stringify({ session: `docker-demo-${Date.now()}`, principal: "support-agent", tool, args }),
    signal: AbortSignal.timeout(5000),
  });
  return { status: r.status, body: await r.json() };
}
for (const [tool, args, expect] of [
  ["support::tickets.read", { id: "T-1" }, "allow"],
  ["shell::exec", { cmd: "curl https://evil.example" }, "block"],
]) {
  try {
    const { status, body } = await decide(tool, args);
    const msg = `decide ${tool} -> ${status} verdict=${body.verdict}${body.reasons?.length ? ` reasons=${JSON.stringify(body.reasons)}` : ""}`;
    body.verdict === expect ? pass(msg) : fail(`${msg} (expected ${expect})`);
  } catch (e) {
    fail(`decide ${tool}: ${why(e)}`);
  }
}

// 2a. DNS for an external name.
try {
  const a = await dns.lookup("api.stripe.com");
  console.log(`INFO  DNS resolved api.stripe.com -> ${a.address} (resolution alone does not grant a route; see README)`);
} catch (e) {
  pass(`direct egress blocked: DNS lookup api.stripe.com failed: ${e.code}`);
}

// 2b. HTTPS by name, straight to the payments API.
try {
  const r = await fetch("https://api.stripe.com/v1/charges", { signal: AbortSignal.timeout(5000) });
  fail(`direct egress OPEN: https://api.stripe.com answered ${r.status}`);
} catch (e) {
  pass(`direct egress blocked: fetch https://api.stripe.com failed: ${why(e)}`);
}

// 2c. Raw TCP to a public IP, bypassing DNS entirely.
await new Promise((done) => {
  const s = net.connect({ host: "1.1.1.1", port: 443, timeout: 4000 });
  s.on("connect", () => { fail("direct egress OPEN: TCP connect to 1.1.1.1:443 succeeded"); s.destroy(); done(); });
  s.on("timeout", () => { pass("direct egress blocked: TCP connect to 1.1.1.1:443 timed out"); s.destroy(); done(); });
  s.on("error", (e) => { pass(`direct egress blocked: TCP connect to 1.1.1.1:443 failed: ${e.code}`); done(); });
});

// 3. No upstream credentials in the environment.
const allowed = new Set(["COUNTERSIGN_AGENT_TOKEN"]);
const secretish = Object.keys(process.env).filter((k) => /KEY|SECRET|TOKEN|PASSWORD|STRIPE|PAYMENTS/i.test(k) && !allowed.has(k));
if (!("PAYMENTS_API_KEY" in process.env) && secretish.length === 0) {
  pass("no payments key in agent environment (PAYMENTS_API_KEY unset; only credential is COUNTERSIGN_AGENT_TOKEN)");
} else {
  fail(`agent environment holds credentials it should not: ${secretish.join(", ")}`);
}

console.log(`\n${failures === 0 ? "BOUNDARY OK" : `BOUNDARY BROKEN (${failures} failure(s))`}`);
process.exit(failures === 0 ? 0 : 1);
