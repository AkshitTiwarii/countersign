// Countersign for OpenClaw. Every tool call is checked by the open-source Countersign guard before it runs:
// blocked calls never run, risky ones use OpenClaw's own approval prompt (or your phone, if set up),
// and everything else carries on untouched. Rules and the log live in ~/.countersign.
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { preCall, postCall } from "./lib/countersign-guard-lib.mjs";

/** Translate an OpenClaw tool call into the shapes the guard understands. */
function toCall(event, ctx) {
  const p = event.params ?? {};
  const base = { cwd: p.workdir ?? process.cwd(), session: ctx?.sessionKey ?? ctx?.sessionId ?? "openclaw", agent: "openclaw" };
  switch (event.toolName) {
    case "exec":
    case "bash":
      return [{ ...base, tool: "Bash", input: { command: p.command ?? "" } }];
    case "write":
    case "edit":
      return [{ ...base, tool: "Write", input: { file_path: p.path ?? p.file_path ?? "" } }];
    case "apply_patch":
      return (event.derivedPaths?.length ? event.derivedPaths : [""]).map((path) => ({ ...base, tool: "Write", input: { file_path: path } }));
    case "read":
      return [{ ...base, tool: "Read", input: { file_path: p.path ?? p.file_path ?? "" } }];
    case "web_fetch":
      return [{ ...base, tool: "WebFetch", input: { url: p.url ?? "" } }];
    case "message": {
      // Messages go out on a channel (WhatsApp, Telegram, Slack...): treat them like that channel's MCP tool.
      const channel = String(p.channel ?? "message").replace(/[^A-Za-z0-9_-]/g, "-");
      return [{ ...base, tool: `mcp__${channel}__${p.action ?? "send"}_message`, input: p }];
    }
    default: {
      const mcp = String(event.toolName).match(/^(.+?)__(.+)$/);
      return [{ ...base, tool: mcp ? `mcp__${mcp[1]}__${mcp[2]}` : String(event.toolName), input: p }];
    }
  }
}

export default definePluginEntry({
  id: "countersign",
  name: "Countersign",
  description: "Checks every tool call before it runs",
  register(api) {
    api.on(
      "before_tool_call",
      async (event, ctx) => {
        let ask = null;
        for (const call of toCall(event, ctx)) {
          const o = await preCall(call, { canAsk: true });
          if (o.kind === "deny") return { block: true, blockReason: o.reason };
          if (o.kind === "ask") ask ??= o.reason;
        }
        if (ask) {
          return {
            requireApproval: {
              title: "Countersign needs your OK",
              description: ask.replace(/^Countersign needs your OK: /, ""),
              severity: "warning",
              allowedDecisions: ["allow-once", "deny"],
            },
          };
        }
        return undefined;
      },
      // Phone approvals can take a while; OpenClaw blocks the call if the hook times out, which is the safe side.
      { priority: 1000, timeoutMs: 620000 },
    );
    if (typeof api.on === "function") {
      try {
        api.on("after_tool_call", async (event, ctx) => {
          // The result is read too: injected instructions or leaked keys change what the session may do next.
          for (const call of toCall(event, ctx)) await postCall(call, event.result ?? event.output ?? event.response);
        });
      } catch {
        /* older OpenClaw without after_tool_call: budgets count asks instead of runs */
      }
    }
  },
});
