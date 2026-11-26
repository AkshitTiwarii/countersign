/**
 * Turns an agent's tool call into the plain actions it would take, in one shared vocabulary:
 *
 *   fs::delete, fs::write, secret::read, net::upload, git::push, db::destructive,
 *   infra::change, pkg::publish, email::send, email::delete, money::pay, files::share, ...
 *
 * Rule packs are written against this vocabulary, so one policy covers Claude Code, Gemini CLI,
 * OpenClaw and any MCP server, including servers Countersign has never seen before.
 */
import { classifyShell, guardPathKind, isPersistencePath, isSecretPath, isSystemPath, isTempPath, pathInfo, type ShellContext } from "./shell";

export type Action = { tool: string; args: Record<string, unknown> };

const SQL_DANGER = /\b(drop\s+(table|database|schema)|truncate\s+(table\s+)?\w|delete\s+from\s+[\w."]+\s*(;|$|returning)|alter\s+table\s+[\w."]+\s+drop)/i;

function fileAction(tool: "fs::write" | "fs::read", path: string, ctx: ShellContext): Action {
  const info = pathInfo(path, ctx);
  if (tool === "fs::read" && isSecretPath(path)) return { tool: "secret::read", args: { paths: [path] } };
  const guarded = tool === "fs::write" ? guardPathKind(path, ctx) : null;
  return {
    tool,
    args: {
      path,
      outside: info.outside && !isTempPath(path) ? 1 : 0,
      secret: isSecretPath(path) ? 1 : 0,
      system: isSystemPath(path) ? 1 : 0,
      persist: isPersistencePath(path) ? 1 : 0,
      ...(guarded ? { guarded } : {}),
    },
  };
}

/** Claude Code built-in tools (and Gemini CLI's, which use similar names). */
export function actionsForBuiltin(tool: string, input: Record<string, unknown>, ctx: ShellContext): Action[] {
  const str = (k: string) => (typeof input[k] === "string" ? (input[k] as string) : "");
  switch (tool) {
    case "Bash":
    case "PowerShell":
    case "run_shell_command":
    case "shell":
    case "exec":
      return classifyShell(str("command"), ctx);
    case "Write":
    case "Edit":
    case "MultiEdit":
    case "write_file":
    case "replace":
    case "edit":
      return [fileAction("fs::write", str("file_path") || str("path") || str("absolute_path"), ctx)];
    case "NotebookEdit":
      return [fileAction("fs::write", str("notebook_path") || str("file_path"), ctx)];
    case "Read":
    case "read_file":
    case "read_many_files":
      return [fileAction("fs::read", str("file_path") || str("path") || str("absolute_path"), ctx)];
    case "WebFetch":
    case "web_fetch": {
      let host = "";
      try {
        host = new URL(str("url") || str("prompt").match(/https?:\/\/\S+/)?.[0] || "").hostname;
      } catch {
        /* no URL */
      }
      return [{ tool: "net::fetch", args: { host } }];
    }
    default:
      return [{ tool: `agent::${tool}`, args: {} }];
  }
}

/* ---------------------------------------------------------------- any MCP server */

const DOMAINS: [string, RegExp][] = [
  ["email", /gmail|e?mail|outlook|imap|smtp|resend|sendgrid|postmark|mailgun|proton/i],
  ["money", /stripe|paypal|razorpay|square|plaid|wise|bank|payment|billing|cashfree|paytm|upi|adyen|braintree/i],
  ["files", /drive|dropbox|box|onedrive|sharepoint|filesystem|^fs$|files?|s3|storage|notion|docs|sheets/i],
  ["git", /github|gitlab|bitbucket|^git$/i],
  ["db", /postgres|mysql|sqlite|supabase|neon|mongo|redis|firestore|bigquery|snowflake|clickhouse|database|^db$|sql|prisma|planetscale/i],
  ["chat", /slack|discord|teams|telegram|whatsapp|messag|twitter|^x$|linkedin|reddit/i],
  ["calendar", /calendar|^cal$|calendly/i],
  ["infra", /aws|gcp|gcloud|azure|cloudflare|vercel|netlify|kubernetes|k8s|terraform|docker|fly|render|railway|heroku/i],
  ["crm", /hubspot|salesforce|pipedrive|zendesk|intercom|freshdesk|attio/i],
];

const VERBS: [string, RegExp][] = [
  ["pay", /(^|_)(pay|payout|transfer|refund|charge|capture|send_money|withdraw|disburse)/i],
  ["delete", /(^|_)(delete|remove|trash|purge|drop|destroy|erase|wipe|archive_all|empty|clear|revoke|cancel|uninstall|deprovision)/i],
  ["share", /(^|_)(share|grant|permission|invite|make_public|publish_link|set_acl|add_collaborator|add_member)/i],
  ["send", /(^|_)(send|reply|forward|post|publish|message|tweet|notify|broadcast|email|dm|comment)/i],
  ["write", /(^|_)(create|update|write|insert|edit|upload|merge|push|put|patch|set|move|rename|execute|run|query|apply|deploy|commit|modify|add)/i],
];

const amountOf = (input: Record<string, unknown>) => {
  for (const k of ["amount", "amount_cents", "amount_in_paise", "value", "total", "price"]) if (typeof input[k] === "number") return input[k] as number;
  return undefined;
};

/** Map an MCP tool call to its exact name plus a best-guess plain action, so packs apply to servers we've never seen. */
export function actionsForMcp(server: string, tool: string, input: Record<string, unknown>): Action[] {
  const exact: Action = { tool: `${server}::${tool}`, args: input };
  const domain = DOMAINS.find(([, re]) => re.test(server) || re.test(tool))?.[0];
  const verb = VERBS.find(([, re]) => re.test(tool))?.[0] ?? "read";
  const actions: Action[] = [exact];
  const sql = Object.values(input).find((v) => typeof v === "string" && SQL_DANGER.test(v)) as string | undefined;
  if (sql) actions.push({ tool: "db::destructive", args: { client: server, statement: sql.slice(0, 200) } });
  if (domain && verb !== "read") {
    const n = Array.isArray(input.ids) ? input.ids.length : Array.isArray(input.message_ids) ? input.message_ids.length : Array.isArray(input.messageIds) ? input.messageIds.length : 1;
    actions.push({ tool: `${domain}::${verb}`, args: { server, tool, count: n, ...(amountOf(input) !== undefined ? { amount: amountOf(input) } : {}) } });
  }
  return actions;
}

/** Claude Code names MCP tools mcp__<server>__<tool>. */
export function parseMcpName(name: string): { server: string; tool: string } | null {
  const m = name.match(/^mcp__(.+?)__(.+)$/);
  return m ? { server: m[1]!, tool: m[2]! } : null;
}

export function actionsFor(toolName: string, input: Record<string, unknown>, ctx: ShellContext): Action[] {
  const mcp = parseMcpName(toolName);
  return mcp ? actionsForMcp(mcp.server, mcp.tool, input) : actionsForBuiltin(toolName, input, ctx);
}
