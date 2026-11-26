import { resolve } from "node:path";
import { parseArgs } from "node:util";
import { generateKeyPairSync } from "node:crypto";
import { loadConfig, loadPolicyFile, type Loaded } from "./config";
import { Countersign } from "./service";
import { createHttpServer } from "./http";
import { openStore } from "./store";
import { replay } from "./replay";
import { runPolicyTests } from "./policy-test";
import { runMcpProxy } from "./mcp-proxy";
import { createMcpHttpProxy } from "./mcp-http";
import { SlackApprovals } from "./slack";
import { ControlPlaneSync } from "./sync";
import { Signer } from "./signer";
import { readFileSync } from "node:fs";
import { verifyReceipt, type Receipt } from "./receipt";

const HELP = `countersign <command>

  serve    [--config countersign.yaml]               Run the decision server
  verify   [--config] [--anchor]                     Verify the audit chain and signed checkpoints (--anchor: also against the dashboard)
  replay   --policy new.yaml [--days 7] [--config]   What would change if new.yaml were live
  test     --policy policy.yaml --cases tests.yaml   Run policy unit tests (CI)
  kill     --on | --off [--tool name] [--url]        Emergency stop (needs COUNTERSIGN_ADMIN_TOKEN)
  keygen                                             Print a new Ed25519 signing key for COUNTERSIGN_SIGNING_KEY
  receipt  verify <file> [--key <public key>]        Check a change set's signed receipt (--key: the server key you trust)
  mcp      --server-id id [--session s] [--principal p] -- <command...>
                                                     Proxy a stdio MCP server through Countersign
  mcp-http --server-id id --upstream URL [--listen 7080] [--header "Name: value"]...
                                                     Proxy a Streamable HTTP MCP server; headers may use \${ENV} secrets

Environment: COUNTERSIGN_AGENT_TOKEN, COUNTERSIGN_ADMIN_TOKEN, COUNTERSIGN_SECRET (16+ chars each),
             COUNTERSIGN_DB_URL (optional postgres://… for multi-server), COUNTERSIGN_SIGNING_KEY (optional)
`;

const green = (s: string) => `\x1b[32m${s}\x1b[0m`;
const red = (s: string) => `\x1b[31m${s}\x1b[0m`;
const dim = (s: string) => `\x1b[2m${s}\x1b[0m`;

async function service(l: Loaded) {
  const signer = Signer.load({ envKey: process.env.COUNTERSIGN_SIGNING_KEY, file: l.config.server.signing_key_file });
  return Countersign.create({ config: l.config, policy: l.policy, policyHash: l.policyHash, hmacKey: l.secrets.hmacKey, signer, serverName: l.config.server.name });
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  const sep = rest.indexOf("--");
  const own = sep >= 0 ? rest.slice(0, sep) : rest;
  const passthrough = sep >= 0 ? rest.slice(sep + 1) : [];
  const { values } = parseArgs({
    args: own,
    options: {
      config: { type: "string", default: "countersign.yaml" },
      policy: { type: "string" },
      cases: { type: "string" },
      days: { type: "string", default: "7" },
      on: { type: "boolean" },
      off: { type: "boolean" },
      anchor: { type: "boolean" },
      tool: { type: "string", multiple: true },
      url: { type: "string", default: process.env.COUNTERSIGN_URL ?? "http://127.0.0.1:7070" },
      "server-id": { type: "string" },
      session: { type: "string" },
      principal: { type: "string" },
      pins: { type: "string", default: ".countersign-pins.json" },
      upstream: { type: "string" },
      listen: { type: "string", default: "7080" },
      header: { type: "string", multiple: true },
      key: { type: "string" },
    },
    allowPositionals: true,
  });

  switch (cmd) {
    case "serve": {
      const l = loadConfig(values.config!);
      const cs = await service(l);
      const slack = l.config.slack ? new SlackApprovals(cs, l.config.slack) : undefined;
      slack?.attach();
      const server = createHttpServer(cs, { agent: l.secrets.agentToken, admin: l.secrets.adminToken }, slack);
      const timer = setInterval(() => void cs.checkpoint().catch((e) => console.error("[countersign] checkpoint failed:", e)), l.config.server.checkpoint_interval_seconds * 1000);
      timer.unref();
      const sync = l.config.control_plane ? new ControlPlaneSync(cs, l.config.control_plane) : undefined;
      sync?.start();
      server.listen(l.config.server.port, l.config.server.host, async () => {
        console.log(`${green("●")} Countersign listening on http://${l.config.server.host}:${l.config.server.port}`);
        console.log(dim(`  server ${cs.serverName} · policy ${l.policyHash.slice(0, 12)} · mode ${await cs.mode()} · store ${cs.store.dialect}`));
        if (slack) console.log(dim(`  slack approvals: ${slack.interactive ? "interactive" : "link only"}`));
        if (sync) console.log(dim(`  reporting to ${l.config.control_plane!.url}`));
      });
      const stop = async () => {
        await cs.checkpoint().catch(() => {});
        sync?.stop();
        server.close();
        await cs.store.close();
        process.exit(0);
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
      return;
    }
    case "verify": {
      const l = loadConfig(values.config!);
      const cs = await service(l);
      const sync = values.anchor && l.config.control_plane ? new ControlPlaneSync(cs, l.config.control_plane) : undefined;
      if (values.anchor && !sync) throw new Error("--anchor needs control_plane in countersign.yaml");
      const r = await cs.verify(sync ? (seq, head) => sync.anchorMatches(seq, head) : undefined);
      if (r.ok) console.log(`${green("✓")} audit chain verified · ${r.count} records · ${"checkpoints" in r ? r.checkpoints : 0} signed checkpoints · head ${r.head?.slice(0, 16)}${sync ? " · matches the dashboard's anchors" : ""}`);
      else {
        console.log(`${red("✗")} audit chain BROKEN at record ${r.brokenAt}: ${r.reason}`);
        process.exitCode = 1;
      }
      await cs.store.close();
      return;
    }
    case "replay": {
      if (!values.policy) throw new Error("--policy is required");
      const l = loadConfig(values.config!);
      const { policy, hash } = loadPolicyFile(resolve(values.policy));
      const store = await openStore(l.config.server.db);
      const r = await replay(store, policy, Date.now() - Number(values.days) * 86_400_000);
      console.log(`Replayed ${r.total} recorded actions from the last ${values.days} days against ${values.policy} (${hash.slice(0, 12)})\n`);
      console.log(`  unchanged            ${r.total - r.changed}`);
      for (const [k, n] of Object.entries(r.transitions)) console.log(`  ${k.padEnd(20)} ${n}`);
      if (r.skipped) console.log(dim(`  skipped              ${r.skipped} (kill switch or outages, not policy)`));
      console.log(`\n  approvals per day    ${r.approvalsPerDay.before} → ${r.approvalsPerDay.after}`);
      console.log(`  autonomy             ${r.autonomy.before}% → ${r.autonomy.after}%  ${dim("(share of actions that run with no person involved)")}`);
      if (r.examples.length) {
        console.log("\n  Examples:");
        for (const e of r.examples) console.log(`   ${e.tool}  ${e.from} → ${e.to}  ${dim(e.reason)}`);
      }
      await store.close();
      return;
    }
    case "test": {
      if (!values.policy || !values.cases) throw new Error("--policy and --cases are required");
      const { policy } = loadPolicyFile(resolve(values.policy));
      const r = runPolicyTests(policy, resolve(values.cases));
      for (const f of r.failed) console.log(`${red("✗")} ${f.name} (step ${f.step}): expected ${f.expected}, got ${f.got}\n   ${dim(f.reasons.join(" · "))}`);
      console.log(`${r.failed.length ? red("FAIL") : green("PASS")} ${r.passed} passed, ${r.failed.length} failed`);
      if (r.failed.length) process.exitCode = 1;
      return;
    }
    case "kill": {
      const token = process.env.COUNTERSIGN_ADMIN_TOKEN;
      if (!token) throw new Error("COUNTERSIGN_ADMIN_TOKEN is required");
      const body = values.off ? { all: false, tools: [] } : values.tool?.length ? { all: false, tools: values.tool } : { all: true, tools: [] };
      const res = await fetch(`${values.url}/v1/admin/kill`, {
        method: "POST",
        headers: { authorization: `Bearer ${token}`, "content-type": "application/json", "x-countersign-actor": process.env.USER ?? process.env.USERNAME ?? "cli" },
        body: JSON.stringify(body),
      });
      console.log(res.ok ? `${values.off ? green("Resumed") : red("Stopped")}: ${JSON.stringify(await res.json())}` : `Failed: ${res.status}`);
      return;
    }
    case "receipt": {
      const [sub, file] = own.filter((a) => !a.startsWith("--") && a !== values.key);
      if (sub !== "verify" || !file) throw new Error("usage: countersign receipt verify <file> [--key <public key>]");
      const r = JSON.parse(readFileSync(file, "utf8")) as Receipt;
      const v = verifyReceipt(r, values.key);
      if (!v.ok) {
        console.error(`receipt INVALID: ${v.reason}`);
        process.exitCode = 1;
        return;
      }
      const b = r.receipt;
      console.log(`receipt valid${v.trusted ? "" : " (signature checks out; pass --key to also check it is the server you trust)"}`);
      console.log(`  change set ${b.changeset} (${b.template}) on ${b.server}: ${b.status}`);
      const refused = b.ops.filter((o) => o.status === "blocked").length;
      console.log(`  approved by ${b.approvals.map((a) => a.approver).join(", ") || "nobody"}; ${b.ops.filter((o) => o.status === "executed").length} of ${b.ops.length - refused} operations executed, ${refused} refused at staging`);
      console.log(`  signed by ${r.public_key}`);
      return;
    }
    case "keygen": {
      const { privateKey } = generateKeyPairSync("ed25519");
      console.log((privateKey.export({ format: "der", type: "pkcs8" }) as Buffer).toString("base64"));
      return;
    }
    case "mcp": {
      const token = process.env.COUNTERSIGN_AGENT_TOKEN;
      if (!token) throw new Error("COUNTERSIGN_AGENT_TOKEN is required");
      if (!values["server-id"] || !passthrough.length) throw new Error("usage: countersign mcp --server-id id -- <command...>");
      runMcpProxy({
        serverId: values["server-id"],
        command: passthrough,
        url: values.url!,
        token,
        session: values.session ?? `mcp-${Date.now()}`,
        principal: values.principal ?? "mcp-agent",
        pinsFile: resolve(values.pins!),
        log: (m) => process.stderr.write(`[countersign] ${m}\n`),
      });
      return;
    }
    case "mcp-http": {
      const token = process.env.COUNTERSIGN_AGENT_TOKEN;
      if (!token) throw new Error("COUNTERSIGN_AGENT_TOKEN is required");
      if (!values["server-id"] || !values.upstream) throw new Error("usage: countersign mcp-http --server-id id --upstream https://…/mcp");
      const headers: Record<string, string> = {};
      for (const h of values.header ?? []) {
        const i = h.indexOf(":");
        if (i > 0) headers[h.slice(0, i).trim()] = h.slice(i + 1).trim();
      }
      const port = Number(values.listen);
      createMcpHttpProxy({
        serverId: values["server-id"],
        upstream: values.upstream,
        upstreamHeaders: headers,
        url: values.url!,
        token,
        clientToken: token,
        defaultSession: values.session ?? `mcp-http-${Date.now()}`,
        principal: values.principal ?? "mcp-agent",
        pinsFile: resolve(values.pins!),
        log: (m) => process.stderr.write(`[countersign] ${m}\n`),
      }).listen(port, "127.0.0.1", () => console.log(`${green("●")} MCP proxy on http://127.0.0.1:${port}/mcp → ${values.upstream}`));
      return;
    }
    default:
      console.log(HELP);
  }
}

main().catch((e) => {
  console.error(red(e instanceof Error ? e.message : String(e)));
  process.exit(1);
});
