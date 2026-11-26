/**
 * Gemini CLI (BeforeTool / AfterTool) and Antigravity CLI (PreToolUse / PostToolUse) hook adapters.
 *
 * Gemini CLI hooks can allow or deny but can't show an approval prompt, so actions that need a person
 * go to the phone if it's set up and are refused with an explanation otherwise. The extension also ships
 * Gemini policy rules (policies/countersign.toml) that make Gemini itself ask before the most common ones.
 *
 * Antigravity CLI hooks support "ask", so they behave like Claude Code.
 */
import { postCall, preCall } from "./hook-core";
import type { HookOutput } from "./claude-code";

type GeminiInput = {
  hook_event_name?: string;
  session_id?: string;
  cwd?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  mcp_context?: { server_name?: string; tool_name?: string };
  tool_response?: unknown;
};

/** Map Gemini tool names to the shared ones (MCP tools become mcp__server__tool). */
export function geminiTool(i: GeminiInput): string {
  if (i.mcp_context?.server_name && i.mcp_context.tool_name) return `mcp__${i.mcp_context.server_name}__${i.mcp_context.tool_name}`;
  return i.tool_name ?? "";
}

export async function handleGeminiHook(raw: string): Promise<HookOutput> {
  let i: GeminiInput;
  try {
    i = JSON.parse(raw) as GeminiInput;
  } catch {
    return { stdout: "", exitCode: 0 };
  }
  const input = { ...(i.tool_input ?? {}) };
  // web_fetch carries its URLs inside the prompt; run_shell_command may run in another directory.
  const cwd = typeof input.dir_path === "string" ? input.dir_path : i.cwd ?? process.cwd();
  const call = { tool: geminiTool(i), input, cwd, session: i.session_id ?? "default", agent: "gemini-cli" };
  if (i.hook_event_name === "AfterTool") {
    const r = await postCall(call, i.tool_response);
    return {
      stdout: JSON.stringify(r.warning ? { decision: "allow", systemMessage: r.warning, hookSpecificOutput: { hookEventName: "AfterTool", additionalContext: r.warning } } : { decision: "allow" }),
      exitCode: 0,
    };
  }
  const o = await preCall(call, { canAsk: false });
  // Gemini fails open on unparseable output, so always answer with valid JSON.
  if (o.kind === "deny") return { stdout: JSON.stringify({ decision: "deny", reason: o.reason, systemMessage: o.reason }), exitCode: 0 };
  return { stdout: JSON.stringify({ decision: "allow" }), exitCode: 0 };
}

type AgyInput = { conversationId?: string; workspacePaths?: string[]; toolCall?: { name?: string; args?: Record<string, unknown>; result?: unknown; output?: unknown }; toolResult?: unknown; result?: unknown };

const AGY_TOOLS: Record<string, string> = {
  run_command: "Bash",
  write_to_file: "Write",
  replace_file_content: "Edit",
  multi_replace_file_content: "Edit",
  view_file: "Read",
  read_url_content: "WebFetch",
};

/** Antigravity's argument names differ; normalise the ones the classifier reads. */
function agyInput(args: Record<string, unknown>): Record<string, unknown> {
  const pick = (...k: string[]) => k.map((x) => args[x]).find((v) => typeof v === "string");
  return {
    ...args,
    command: pick("command", "CommandLine", "commandLine", "cmd"),
    file_path: pick("file_path", "TargetFile", "targetFile", "AbsolutePath", "absolutePath", "path"),
    url: pick("url", "Url"),
  };
}

export async function handleAntigravityHook(raw: string, event: "pre" | "post"): Promise<HookOutput> {
  let i: AgyInput;
  try {
    i = JSON.parse(raw) as AgyInput;
  } catch {
    return { stdout: "", exitCode: 0 };
  }
  const name = i.toolCall?.name ?? "";
  const mcp = name.match(/^mcp_(.+?)_(.+)$/);
  const call = {
    tool: AGY_TOOLS[name] ?? (mcp ? `mcp__${mcp[1]}__${mcp[2]}` : name),
    input: agyInput(i.toolCall?.args ?? {}),
    cwd: i.workspacePaths?.[0] ?? process.cwd(),
    session: i.conversationId ?? "default",
    agent: "antigravity",
  };
  if (event === "post") {
    const r = await postCall(call, i.toolCall?.result ?? i.toolCall?.output ?? i.toolResult ?? i.result);
    return { stdout: r.warning ? JSON.stringify({ decision: "allow", reason: r.warning, additionalContext: r.warning }) : "", exitCode: 0 };
  }
  const o = await preCall(call, { canAsk: true });
  if (o.kind === "silent") return { stdout: "", exitCode: 0 };
  return { stdout: JSON.stringify({ decision: o.kind === "allow" ? "allow" : o.kind, reason: o.reason }), exitCode: 0 };
}
