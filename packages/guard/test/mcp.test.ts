import { describe, expect, it } from "vitest";
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

/** Drives `countersign-guard mcp` (the built bundle) around a fake Gmail server, as an MCP client would. */
function client(elicitation: boolean) {
  const proc = spawn(process.execPath, [join(__dirname, "..", "dist", "countersign-guard.mjs"), "mcp", "--name", "gmail", "--", process.execPath, join(__dirname, "fixtures", "fake-gmail.mjs")], {
    env: { ...process.env, COUNTERSIGN_HOME: mkdtempSync(join(tmpdir(), "cs-mcp-")), COUNTERSIGN_PHONE: "off" },
    stdio: ["pipe", "pipe", "inherit"],
  });
  const waiting = new Map<string | number, (m: any) => void>();
  const prompts: any[] = [];
  let answer: "accept" | "decline" = "accept";
  createInterface({ input: proc.stdout }).on("line", (line) => {
    const m = JSON.parse(line);
    if (m.method === "elicitation/create") {
      prompts.push(m);
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: m.id, result: { action: answer } })}\n`);
      return;
    }
    waiting.get(m.id)?.(m);
  });
  let n = 0;
  const rpc = (method: string, params: object) =>
    new Promise<any>((res) => {
      const id = ++n;
      waiting.set(id, res);
      proc.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
    });
  const init = rpc("initialize", { protocolVersion: "2025-11-25", capabilities: elicitation ? { elicitation: {} } : {}, clientInfo: { name: "test", version: "1" } });
  return { rpc, init, prompts, setAnswer: (a: "accept" | "decline") => (answer = a), close: () => proc.kill() };
}

describe("MCP wrapper", () => {
  it("passes safe calls through, asks through the client, and honours the answer", async () => {
    const c = client(true);
    try {
      await c.init;
      expect((await c.rpc("tools/list", {})).result.tools).toHaveLength(2);
      const del = await c.rpc("tools/call", { name: "delete_email", arguments: { id: "1" } });
      expect(del.result.content[0].text).toBe("ran delete_email");
      const sent = await c.rpc("tools/call", { name: "send_email", arguments: { to: "a@b.c" } });
      expect(c.prompts[0].params.message).toContain("Sends email through gmail");
      expect(sent.result.content[0].text).toBe("ran send_email");
      c.setAnswer("decline");
      const declined = await c.rpc("tools/call", { name: "send_email", arguments: { to: "x@y.z" } });
      expect(declined.result.isError).toBe(true);
      expect(declined.result.content[0].text).toContain("declined");
    } finally {
      c.close();
    }
  }, 30_000);

  it("refuses with an explanation when the client can't ask and no phone is set up", async () => {
    const c = client(false);
    try {
      await c.init;
      const r = await c.rpc("tools/call", { name: "send_email", arguments: { to: "a@b.c" } });
      expect(r.result.isError).toBe(true);
      expect(r.result.content[0].text).toContain("can't show an approval prompt");
      expect(c.prompts).toHaveLength(0);
    } finally {
      c.close();
    }
  }, 30_000);
});
