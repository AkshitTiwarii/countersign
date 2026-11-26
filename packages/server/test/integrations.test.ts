import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createHmac } from "node:crypto";
import { createServer, type Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { AddressInfo } from "node:net";
import { parsePolicy, type CompiledPolicy } from "@countersign/core";
import { Countersign } from "../src/service";
import { configSchema } from "../src/config";
import { SqliteStore } from "../src/store";
import { SlackApprovals } from "../src/slack";
import { createHttpServer } from "../src/http";
import { createMcpHttpProxy } from "../src/mcp-http";

/** Slack approvals and the Streamable HTTP MCP proxy, exercised against real services with fake upstreams. */

async function service(policy: Record<string, unknown>) {
  const parsed = parsePolicy(policy);
  if (!parsed.ok) throw new Error(JSON.stringify(parsed.errors));
  return Countersign.create({
    config: configSchema.parse({ server: { db: ":memory:" } }),
    policy: parsed.policy as CompiledPolicy,
    policyHash: "test-policy",
    hmacKey: "test-hmac-key-0123456789",
    store: new SqliteStore(":memory:"),
    serverName: "test-server",
  });
}

const listen = (s: Server) => new Promise<string>((r) => s.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)));

/* ---------------------------------------------------------------- Slack */

describe("Slack approvals", () => {
  const SECRET = "slack-signing-secret";
  const NOW = 1_800_000_000_000;

  async function setup() {
    const cs = await service({
      default: "deny",
      tools: { "payments::refund.create": { sink: "tenant", approve_above: { amount: 500 }, money: ["amount"] } },
    });
    const calls: { method: string; body: Record<string, unknown> }[] = [];
    const fetchImpl = (async (url: string, init?: RequestInit) => {
      const method = String(url).replace("https://slack.com/api/", "");
      const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
      calls.push({ method, body });
      if (method === "users.info") return Response.json({ ok: true, user: { profile: { email: "priya@acme.test" } } });
      return Response.json({ ok: true });
    }) as typeof fetch;
    const slack = new SlackApprovals(cs, { bot_token: "xoxb-test", signing_secret: SECRET, channel: "C123" }, fetchImpl, () => NOW);
    const d = await cs.decide({
      session: "s1",
      principal: "support-agent",
      tool: "payments::refund.create",
      args: { order_id: "A-1", amount: 12000, note: "café" },
    });
    expect(d.status).toBe("pending_approval");
    return { cs, slack, calls, id: d.decision_id };
  }

  const signed = (payload: unknown, ts = String(NOW / 1000)) => {
    const raw = `payload=${encodeURIComponent(JSON.stringify(payload))}`;
    const sig = `v0=${createHmac("sha256", SECRET).update(`v0:${ts}:${raw}`).digest("hex")}`;
    return { raw, headers: { "x-slack-request-timestamp": ts, "x-slack-signature": sig } };
  };

  it("posts the exact payload, with non-ASCII characters made visible and money in normal units", async () => {
    const { cs, slack, calls, id } = await setup();
    await slack.post((await cs.row(id))!, "https://cs.test/approve/x");
    const post = calls.find((c) => c.method === "chat.postMessage")!;
    const text = JSON.stringify(post.body.blocks);
    expect(post.body.channel).toBe("C123");
    expect(text).toContain("caf[U+E9]");
    expect(text).toContain("120.00");
    expect(text).toContain("cs_review");
  });

  it("rejects unsigned, forged and replayed requests", async () => {
    const { slack } = await setup();
    const ok = signed({ type: "block_actions" });
    expect((await slack.handle(ok.raw, {})).status).toBe(401);
    expect((await slack.handle(ok.raw, { ...ok.headers, "x-slack-signature": "v0=" + "0".repeat(64) })).status).toBe(401);
    const old = signed({ type: "block_actions" }, String(NOW / 1000 - 600));
    expect((await slack.handle(old.raw, old.headers)).status).toBe(401);
    expect((await slack.handle(ok.raw, ok.headers)).status).toBe(200);
  });

  it("approves through the modal only when the exact amount is typed", async () => {
    const { cs, slack, calls, id } = await setup();
    const review = signed({ type: "block_actions", trigger_id: "t1", user: { id: "U1" }, actions: [{ action_id: "cs_review", value: id }], container: { channel_id: "C123", message_ts: "1.2" } });
    await slack.handle(review.raw, review.headers);
    const modal = calls.find((c) => c.method === "views.open")!;
    expect(JSON.stringify(modal.body)).toContain("120.00");

    const submit = (typed: string) =>
      signed({
        type: "view_submission",
        user: { id: "U1" },
        view: { callback_id: "cs_approve", private_metadata: JSON.stringify({ id, channel: "C123", ts: "1.2" }), state: { values: { confirm: { typed: { value: typed } } } } },
      });
    const wrong = submit("480");
    const r1 = await slack.handle(wrong.raw, wrong.headers);
    expect(r1.body).toMatchObject({ response_action: "errors" });
    expect((await cs.get(id)).status).toBe("pending_approval");

    const right = submit("120.00");
    const r2 = await slack.handle(right.raw, right.headers);
    expect(r2.body).toEqual({ response_action: "clear" });
    const after = await cs.get(id);
    expect(after.status).toBe("ready");
    expect(calls.some((c) => c.method === "chat.update")).toBe(true);
    // The approver's identity is their Slack email, recorded on the decision.
    expect((await cs.row(id))!.approvals_json).toContain("priya@acme.test");
  });

  it("rejects from the message button", async () => {
    const { cs, slack, id } = await setup();
    const rej = signed({ type: "block_actions", user: { id: "U1" }, actions: [{ action_id: "cs_reject", value: id }], container: { channel_id: "C123", message_ts: "1.2" } });
    await slack.handle(rej.raw, rej.headers);
    expect((await cs.get(id)).status).toBe("denied");
  });
});

/* ---------------------------------------------------------------- MCP over HTTP */

describe("Streamable HTTP MCP proxy", () => {
  const AGENT = "agent-token-0123456789";
  let mode: "json" | "sse" = "json";
  const upstreamSeen: { method: string; auth?: string; clientAuth: boolean }[] = [];
  let upstream: Server, csHttp: Server, proxy: Server, proxyUrl: string, dir: string;

  beforeAll(async () => {
    upstream = createServer((req, res) => {
      let raw = "";
      req.on("data", (c) => (raw += c));
      req.on("end", () => {
        const m = JSON.parse(raw) as { id: number; method: string; params?: { name?: string } };
        upstreamSeen.push({ method: m.method, auth: req.headers.authorization, clientAuth: req.headers.authorization === `Bearer ${AGENT}` });
        const result =
          m.method === "tools/list"
            ? { tools: [{ name: "tickets.read", description: "Read a ticket", inputSchema: { type: "object" } }, { name: "shell.exec", description: "Run a command", inputSchema: { type: "object" } }] }
            : { content: [{ type: "text", text: `ran ${m.params?.name}` }] };
        const reply = JSON.stringify({ jsonrpc: "2.0", id: m.id, result });
        if (mode === "sse") {
          res.writeHead(200, { "content-type": "text/event-stream", "mcp-session-id": "sess-1" });
          res.write(`: keepalive\n\n`);
          res.end(`event: message\ndata: ${reply}\n\n`);
        } else res.writeHead(200, { "content-type": "application/json", "mcp-session-id": "sess-1" }).end(reply);
      });
    });
    const upstreamUrl = await listen(upstream);

    const cs = await service({ default: "deny", allow: ["up::tickets.read"] });
    csHttp = createHttpServer(cs, { agent: AGENT, admin: "admin-token-0123456789" });
    const csUrl = await listen(csHttp);

    dir = mkdtempSync(join(tmpdir(), "cs-mcp-"));
    proxy = createMcpHttpProxy({
      serverId: "up",
      url: csUrl,
      token: AGENT,
      principal: "agent",
      pinsFile: join(dir, "pins.json"),
      log: () => {},
      upstream: `${upstreamUrl}/mcp`,
      upstreamHeaders: { Authorization: "Bearer ${UP_KEY}" },
      clientToken: AGENT,
      defaultSession: "mcp-test",
      env: { UP_KEY: "upstream-secret" },
    });
    proxyUrl = `${await listen(proxy)}/mcp`;
  });

  afterAll(() => {
    for (const s of [proxy, csHttp, upstream]) s?.close();
    rmSync(dir, { recursive: true, force: true });
  });

  let n = 0;
  const rpc = async (method: string, params: object, headers: Record<string, string> = {}) => {
    const res = await fetch(proxyUrl, {
      method: "POST",
      headers: { authorization: `Bearer ${AGENT}`, "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++n, method, params }),
    });
    return res;
  };
  const sseData = (text: string) => text.split("\n").filter((l) => l.startsWith("data:")).map((l) => JSON.parse(l.slice(5)));

  it("requires the agent token", async () => {
    const res = await fetch(proxyUrl, { method: "POST", body: "{}" });
    expect(res.status).toBe(401);
  });

  it("pins tools, runs an allowed call with the upstream key injected, and blocks a denied one locally", async () => {
    mode = "json";
    const list = (await (await rpc("tools/list", {})).json()) as { result: { tools: { name: string }[] } };
    expect(list.result.tools.map((t) => t.name)).toEqual(["tickets.read", "shell.exec"]);

    const before = upstreamSeen.length;
    const ok = (await (await rpc("tools/call", { name: "tickets.read", arguments: { id: 7 } })).json()) as { result: { content: { text: string }[]; isError?: boolean } };
    expect(ok.result.isError).toBeFalsy();
    expect(ok.result.content[0]!.text).toBe("ran tickets.read");
    const seen = upstreamSeen.at(-1)!;
    expect(seen.auth).toBe("Bearer upstream-secret");
    expect(seen.clientAuth).toBe(false);

    const blocked = (await (await rpc("tools/call", { name: "shell.exec", arguments: { cmd: "id" } })).json()) as { result: { isError: boolean; content: { text: string }[] } };
    expect(blocked.result.isError).toBe(true);
    expect(blocked.result.content[0]!.text).toMatch(/not permitted/);
    expect(upstreamSeen.length).toBe(before + 1); // the blocked call never reached upstream
  });

  it("relays SSE responses event by event", async () => {
    mode = "sse";
    const res = await rpc("tools/call", { name: "tickets.read", arguments: { id: 8 } });
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(res.headers.get("mcp-session-id")).toBe("sess-1");
    const text = await res.text();
    expect(text).toContain(": keepalive");
    const [msg] = sseData(text) as { result: { content: { text: string }[] } }[];
    expect(msg!.result.content[0]!.text).toBe("ran tickets.read");
  });

  it("rejects routing headers that disagree with the body", async () => {
    mode = "json";
    const before = upstreamSeen.length;
    expect((await rpc("tools/call", { name: "shell.exec", arguments: {} }, { "mcp-method": "tools/list" })).status).toBe(400);
    expect((await rpc("tools/call", { name: "shell.exec", arguments: {} }, { "mcp-method": "tools/call", "mcp-name": "tickets.read" })).status).toBe(400);
    expect(upstreamSeen.length).toBe(before);
  });
});
