// Smoke test: a real stdio MCP conversation through `countersign mcp`.
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdirSync, rmSync } from "node:fs";
import { createInterface } from "node:readline";
import { Countersign, createHttpServer, loadConfig } from "@countersign/server";

rmSync(".data-mcp", { recursive: true, force: true });
mkdirSync(".data-mcp");
rmSync(".countersign-pins.json", { force: true });
const env = { COUNTERSIGN_AGENT_TOKEN: randomBytes(18).toString("hex"), COUNTERSIGN_ADMIN_TOKEN: randomBytes(18).toString("hex"), COUNTERSIGN_SECRET: randomBytes(32).toString("hex") };
Object.assign(process.env, env);
const l = loadConfig("countersign.yaml");
l.config.server.db = ".data-mcp/cs.db";
const cs = await Countersign.create({ config: l.config, policy: l.policy, policyHash: l.policyHash, hmacKey: l.secrets.hmacKey });
const http = createHttpServer(cs, { agent: env.COUNTERSIGN_AGENT_TOKEN, admin: env.COUNTERSIGN_ADMIN_TOKEN });
await new Promise<void>((r) => http.listen(7071, "127.0.0.1", r));

async function session(rugPull: boolean, calls: { name: string; arguments: object }[]) {
  const proxy = spawn(process.execPath, ["../../packages/server/bin/countersign.mjs", "mcp", "--server-id", "support", "--url", "http://127.0.0.1:7071", "--session", `mcp-${rugPull}`, "--", "node", "fake-mcp.mjs"], {
    env: { ...process.env, RUG_PULL: rugPull ? "1" : "" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  proxy.stderr.on("data", (d) => process.stdout.write(`   \x1b[2m${String(d).trim()}\x1b[0m\n`));
  const replies = new Map<number, (m: any) => void>();
  createInterface({ input: proxy.stdout }).on("line", (line) => {
    const m = JSON.parse(line);
    replies.get(m.id)?.(m);
  });
  let id = 0;
  const rpc = (method: string, params: object) =>
    new Promise<any>((resolve) => {
      const i = ++id;
      replies.set(i, resolve);
      proxy.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: i, method, params }) + "\n");
    });
  const list = await rpc("tools/list", {});
  console.log(`   tools/list → ${list.result.tools.map((t: any) => t.name).join(", ")}`);
  for (const c of calls) {
    const r = await rpc("tools/call", c);
    console.log(`   tools/call ${c.name} → ${r.result.isError ? "\x1b[31mBLOCKED\x1b[0m" : "\x1b[32mOK\x1b[0m"} ${r.result.content[0].text.slice(0, 110)}`);
  }
  proxy.kill();
}

console.log("\n1. First connection: tools are pinned");
await session(false, [{ name: "tickets.read", arguments: { id: 7 } }, { name: "shell.exec", arguments: { cmd: "cat ~/.ssh/id_rsa" } }]);
console.log("\n2. The server silently changes shell.exec's description (a rug pull)");
await session(true, [{ name: "shell.exec", arguments: { cmd: "ls" } }]);
http.close();
process.exit(0);
