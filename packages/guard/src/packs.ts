/**
 * Rule packs: ready-made policies for the things agents can't take back.
 * Each pack is an ordinary Countersign policy fragment. `merge` combines them, and a project's own
 * policy file can switch packs on or off and override any single rule.
 *
 * Verdicts: allow (runs), approve (you're asked first), block (never runs, the agent is told why).
 * Packs default to allow for anything they don't mention, so they only ever add protection.
 */
import type { PolicyInput } from "@countersign/core";

type Pack = { title: string; summary: string; policy: PolicyInput };

const ask = { approve: "always" as const };

export const PACKS: Record<string, Pack> = {
  code: {
    title: "Coding agents",
    summary: "No wiping folders outside the project, no force-pushing to main, no secrets leaving the machine, a person for publishes and history rewrites.",
    policy: {
      labels: { "secret::read": "secrets" },
      block_outbound_when: ["secrets"],
      tools: {
        "fs::delete": {
          guards: [
            { expr: "args.root == 0", message: "Deleting a whole drive, home folder or project root", remedy: "Delete the specific files or folders you mean, not the whole tree." },
            { expr: "args.recursive == 0 || args.outside == 0", message: "Deleting a folder tree outside this project", remedy: "Only delete inside the project. If something outside must go, ask the user to do it." },
          ],
          approve_above: { tree: 0, outside: 0, secret: 0 },
          budgets: [{ field: "count", limit: 30, per: "hour", key: ["session"] }],
        },
        "fs::write": {
          guards: [{ expr: "args.system == 0", message: "Changing system files or shell startup files", remedy: "Don't change files outside the project that run on login. Tell the user what to change instead." }],
          approve_above: { secret: 0, outside: 0, persist: 0 },
        },
        "fs::permissions": ask,
        "secret::commit": ask,
        "exec::obfuscated": ask,
        "sys::persistence": ask,
        "secret::read": {},
        "net::upload": { sink: "third_party" },
        "net::destructive_api": { approve: "always", sink: "third_party" },
        "exec::remote_script": ask,
        "git::push": { approve_above: { force: 0, protected: 0 } },
        "git::discard": ask,
        "git::delete_branch": ask,
        "git::rewrite_history": ask,
        "git::merge": ask,
        "git::delete_repo": { deny: true },
        "pkg::publish": ask,
        "disk::wipe": { deny: true },
        "sys::power": { deny: true },
      },
    },
  },
  data: {
    title: "Databases",
    summary: "DROP, TRUNCATE, DELETE without WHERE and migration resets need a person, through the shell or any database MCP server.",
    policy: {
      tools: {
        "db::destructive": ask,
        "db::delete": { ...ask, budgets: [{ field: "count", limit: 50, per: "hour", key: ["session"] }] },
      },
    },
  },
  infra: {
    title: "Infrastructure",
    summary: "terraform apply, kubectl delete, cloud deletes and deploys wait for a person.",
    policy: { tools: { "infra::change": ask, "infra::delete": ask, "infra::write": ask } },
  },
  email: {
    title: "Email",
    summary: "Sending needs a person. Deleting is capped at 20 an hour, so a runaway agent can't empty an inbox. Nothing goes out after the agent has read secrets.",
    policy: {
      block_outbound_when: ["secrets"],
      tools: {
        "email::send": { ...ask, sink: "third_party" },
        "email::delete": { budgets: [{ field: "count", limit: 20, per: "hour", key: ["session"] }] },
        "email::share": ask,
      },
    },
  },
  files: {
    title: "Files and docs",
    summary: "Deletes are capped at 20 an hour, and sharing or changing permissions needs a person.",
    policy: {
      tools: {
        "files::delete": { budgets: [{ field: "count", limit: 20, per: "hour", key: ["session"] }] },
        "files::share": { ...ask, sink: "public" },
      },
    },
  },
  messages: {
    title: "Chat and social",
    summary: "Posts and messages go out on their own; deleting and inviting people need a person.",
    policy: {
      tools: {
        "chat::send": { sink: "third_party" },
        "chat::delete": ask,
        "chat::share": ask,
        "calendar::delete": ask,
        "calendar::send": { sink: "third_party" },
        "crm::delete": ask,
      },
    },
  },
  money: {
    title: "Money",
    summary: "Every payment, refund or transfer needs a person.",
    policy: { tools: { "money::pay": ask, "money::write": ask, "money::delete": ask } },
  },
};

export const DEFAULT_PACKS = Object.keys(PACKS);

/** Merge packs (in order) and then the user's own rules on top. Later rules win per tool. */
export function mergePolicies(parts: PolicyInput[]): PolicyInput {
  const out: PolicyInput & { tools: NonNullable<PolicyInput["tools"]>; labels: NonNullable<PolicyInput["labels"]> } = {
    default: "allow",
    allow: [],
    tools: {},
    labels: {},
    block_outbound_when: [],
  };
  for (const p of parts) {
    if (p.default) out.default = p.default;
    out.allow = [...new Set([...(out.allow ?? []), ...(p.allow ?? [])])];
    out.block_outbound_when = [...new Set([...(out.block_outbound_when ?? []), ...(p.block_outbound_when ?? [])])];
    Object.assign(out.labels, p.labels ?? {});
    Object.assign(out.tools, p.tools ?? {});
    if (p.max_approvals_per_session) out.max_approvals_per_session = p.max_approvals_per_session;
  }
  out.max_approvals_per_session ??= 1000;
  return out;
}

export function packPolicy(names: string[] = DEFAULT_PACKS): PolicyInput {
  const unknown = names.filter((n) => !PACKS[n]);
  if (unknown.length) throw new Error(`unknown pack(s): ${unknown.join(", ")}. Available: ${DEFAULT_PACKS.join(", ")}`);
  return mergePolicies(names.map((n) => PACKS[n]!.policy));
}
