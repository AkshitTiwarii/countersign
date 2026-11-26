/** Plain-language descriptions of actions, for approval prompts, block messages and the log. */
import type { Decision } from "@countersign/core";
import type { Action } from "./actions";

const list = (v: unknown, n = 3) => {
  const a = Array.isArray(v) ? (v as unknown[]).map(String) : typeof v === "string" ? [v] : [];
  return a.length > n ? `${a.slice(0, n).join(", ")} and ${a.length - n} more` : a.join(", ");
};

export function describe(a: Action): string {
  const x = a.args;
  switch (a.tool) {
    case "fs::delete": {
      const what = list(x.paths) || "files";
      const where = x.outside ? " (outside this project)" : "";
      if (x.secret) return `Deletes a secrets file: ${what}`;
      return x.recursive ? `Deletes ${what} and everything inside it${where}` : `Deletes ${what}${where}`;
    }
    case "fs::write":
      if (x.system) return `Changes a system or startup file: ${x.path}`;
      if (x.persist) return `Makes something run automatically later (${x.path})`;
      if (x.secret) return `Writes a secrets file: ${x.path}`;
      return x.outside ? `Writes outside this project: ${x.path}` : `Writes ${x.path}`;
    case "fs::permissions":
      return `Changes file permissions on ${list(x.paths) || "files"}`;
    case "secret::read":
      return `Reads secrets: ${list(x.paths)}`;
    case "exec::remote_script":
      return "Runs a script straight from the internet";
    case "exec::obfuscated":
      return `Runs encoded commands it doesn't show you. Decoded, they are: ${String(x.decoded ?? "").replace(/\s+/g, " ").slice(0, 120)}`;
    case "sys::persistence":
      return `Sets something to start by itself (${x.command})`;
    case "secret::commit":
      return `Adds a secrets file to git: ${list(x.paths)}`;
    case "pkg::install":
      return `Installs ${list(x.packages) || "packages"}`;
    case "net::upload":
      return `Sends data to ${x.host || "another machine"}`;
    case "net::destructive_api":
      return `Calls an API to delete something at ${x.host || "another service"}`;
    case "git::push":
      return x.force ? `Force-pushes to ${x.branch || "a branch"}, which can overwrite other people's work` : `Pushes to ${x.branch}, a protected branch`;
    case "git::discard":
      return `Throws away work that may not be saved anywhere (${x.command})`;
    case "git::delete_branch":
      return `Deletes the branch ${list(x.branches)} even if it isn't merged`;
    case "git::rewrite_history":
      return "Rewrites git history";
    case "git::merge":
      return `Merges pull request ${x.pr}`;
    case "git::delete_repo":
      return `Deletes the repository ${x.repo}`;
    case "db::destructive":
      return `Runs a destructive database command: ${String(x.statement).slice(0, 120)}`;
    case "infra::change":
      return `${x.destroy ? "Destroys" : "Changes"} live infrastructure: ${x.tool} ${x.command}`;
    case "pkg::publish":
      return `Publishes a package to ${x.registry}`;
    case "disk::wipe":
      return "Wipes or reformats a disk";
    case "sys::power":
      return "Shuts down or restarts the machine";
  }
  const m = a.tool.match(/^(\w+)::(pay|delete|share|send|write)$/);
  if (m) {
    const verbs: Record<string, string> = { pay: "Moves money", delete: "Deletes", share: "Shares or changes access", send: "Sends", write: "Changes" };
    const nouns: Record<string, string> = { email: "email", files: "files", git: "repository content", db: "database records", chat: "messages", calendar: "calendar events", infra: "infrastructure", crm: "customer records", money: "" };
    const amount = typeof x.amount === "number" ? ` (${x.amount})` : "";
    const count = typeof x.count === "number" && x.count > 1 ? ` (${x.count} items)` : "";
    return `${verbs[m[2]!]} ${nouns[m[1]!] ?? m[1]} through ${x.server}: ${x.tool}${amount}${count}`.replace(/\s+/g, " ");
  }
  return a.tool;
}

/** Why a single action was blocked or held, in words a person (and the agent) can act on. */
export function reasonFor(a: Action, d: Decision): string {
  const r = d.reasons[0] ?? "";
  if (d.verdict === "approve") return describe(a);
  if (/session carries/.test(r)) return `${describe(a)}, but this session has already read secrets, so nothing may leave the machine`;
  const budget = r.match(/^(hour|day|session) budget [\d,.]+ \/ ([\d,.]+) exceeded/);
  if (budget) return `${describe(a)}: the limit of ${budget[2]} per ${budget[1]} is reached`;
  if (/^no rule|^tool denied/.test(r)) return `${describe(a)}, which this policy never allows`;
  if (/^hidden characters/.test(r)) return "The request contains invisible characters";
  return r || describe(a);
}

/** The same, without paths, commands, statements or hosts: safe to send to a dashboard. */
export function brief(a: Action, d: Decision): string {
  const x = a.args;
  const generic: Record<string, string> = {
    "fs::delete": x.recursive ? (x.outside ? "Deletes a folder tree outside the project" : "Deletes a folder and everything in it") : "Deletes files",
    "fs::write": x.system ? "Changes a system or startup file" : x.persist ? "Makes something run automatically later" : x.secret ? "Writes a secrets file" : "Writes a file outside the project",
    "exec::obfuscated": "Runs encoded commands",
    "sys::persistence": "Sets something to start by itself",
    "secret::commit": "Adds a secrets file to git",
    "fs::permissions": "Changes file permissions",
    "secret::read": "Reads secrets",
    "exec::remote_script": "Runs a script straight from the internet",
    "net::upload": "Sends data off the machine",
    "net::destructive_api": "Calls an API to delete something",
    "git::push": x.force ? "Force-pushes" : "Pushes to a protected branch",
    "git::discard": "Throws away unsaved work",
    "git::delete_branch": "Deletes a branch",
    "git::rewrite_history": "Rewrites git history",
    "git::merge": "Merges a pull request",
    "git::delete_repo": "Deletes a repository",
    "db::destructive": "Runs a destructive database command",
    "infra::change": x.destroy ? "Destroys live infrastructure" : "Changes live infrastructure",
    "pkg::publish": "Publishes a package",
    "disk::wipe": "Wipes a disk",
    "sys::power": "Shuts down or restarts the machine",
  };
  let base = generic[a.tool];
  if (!base) {
    const m = a.tool.match(/^(\w+)::(pay|delete|share|send|write)$/);
    const verbs: Record<string, string> = { pay: "Moves money", delete: "Deletes", share: "Shares or changes access", send: "Sends", write: "Changes" };
    base = m ? `${verbs[m[2]!]} ${m[1] === "money" ? "" : m[1]} through ${x.server}`.replace(/\s+/g, " ") : a.tool;
  }
  const r = d.reasons[0] ?? "";
  if (d.verdict !== "block") return base;
  if (/session carries/.test(r)) return `${base} after the session read secrets`;
  if (/budget .* exceeded/.test(r)) return `${base}: limit reached`;
  if (/^no rule|^tool denied/.test(r)) return `${base}: never allowed`;
  // Guard messages come from the policy and describe the rule, not the data.
  return r || base;
}
