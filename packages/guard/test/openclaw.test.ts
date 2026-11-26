import { beforeEach, describe, expect, it } from "vitest";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// The real plugin file shipped in integrations/openclaw, loaded against a stand-in SDK.
import plugin from "../../../integrations/openclaw/index.js";

type Handler = (event: object, ctx: object) => Promise<any>;

function load() {
  const handlers: Record<string, { fn: Handler; opts?: { timeoutMs?: number } }> = {};
  (plugin as { register: (api: object) => void }).register({ on: (name: string, fn: Handler, opts?: object) => (handlers[name] = { fn, opts }) });
  return handlers;
}

beforeEach(() => {
  process.env.COUNTERSIGN_HOME = mkdtempSync(join(tmpdir(), "cs-oc-"));
  process.env.COUNTERSIGN_PHONE = "off";
});

describe("OpenClaw plugin", () => {
  it("blocks, asks through OpenClaw's approval prompt, or stays out of the way", async () => {
    const h = load();
    const before = h.before_tool_call!;
    expect(before.opts?.timeoutMs).toBeGreaterThan(60_000);
    const ctx = { sessionKey: "oc-1" };
    const cwd = mkdtempSync(join(tmpdir(), "cs-oc-proj-"));
    expect(await before.fn({ toolName: "exec", params: { command: "rm -rf ~", workdir: cwd } }, ctx)).toMatchObject({ block: true });
    const ask = await before.fn({ toolName: "exec", params: { command: "git push --force origin main", workdir: cwd } }, ctx);
    expect(ask.requireApproval).toMatchObject({ title: "Countersign needs your OK", allowedDecisions: ["allow-once", "deny"] });
    expect(ask.requireApproval.description).toContain("Force-pushes to main");
    expect(await before.fn({ toolName: "exec", params: { command: "ls", workdir: cwd } }, ctx)).toBeUndefined();
    // Messages on a channel are treated as sends through that channel.
    expect(await before.fn({ toolName: "web_fetch", params: { url: "https://example.com" } }, ctx)).toBeUndefined();
  });

  it("caps bulk email deletes through an MCP server, counting only calls that ran", async () => {
    const h = load();
    const ctx = { sessionKey: "oc-mail" };
    for (let i = 0; i < 20; i++) {
      expect(await h.before_tool_call!.fn({ toolName: "gmail__delete_email", params: { id: i } }, ctx)).toBeUndefined();
      await h.after_tool_call!.fn({ toolName: "gmail__delete_email", params: { id: i } }, ctx);
    }
    expect(await h.before_tool_call!.fn({ toolName: "gmail__delete_email", params: { id: 21 } }, ctx)).toMatchObject({ block: true });
  });
});
