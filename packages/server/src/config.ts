import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { createHash } from "node:crypto";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import { canonicalize, parsePolicy, type CompiledPolicy } from "@countersign/core";

/**
 * countersign.yaml: how the server runs. The policy itself lives in its own file (policy.yaml)
 * so it can be reviewed, versioned and signed separately.
 */
const httpCall = z
  .object({
    method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]).default("GET"),
    /** May contain {placeholders} filled from args (URL-encoded). */
    url: z.string().url(),
    /** Header values may reference secrets as ${ENV_NAME}; they are injected server-side only. */
    headers: z.record(z.string(), z.string()).default({}),
    timeout_ms: z.number().int().positive().max(30_000).default(5_000),
  })
  .strict();

export const configSchema = z
  .object({
    server: z
      .object({
        port: z.number().int().positive().default(7070),
        host: z.string().default("127.0.0.1"),
        db: z.string().default("./countersign.db"),
        public_url: z.string().url().optional(),
        /** shadow: decide and record, but always let calls through. enforce: block for real. */
        mode: z.enum(["enforce", "shadow"]).default("enforce"),
        approval_ttl_minutes: z.number().int().positive().default(30),
        /** Shown in the dashboard and bound into signed checkpoints. */
        name: z.string().min(1).max(64).default("default"),
        /** Ed25519 key file for audit checkpoints (generated on first run). Prefer COUNTERSIGN_SIGNING_KEY in production. */
        signing_key_file: z.string().default("./countersign-signing.key"),
        checkpoint_interval_seconds: z.number().int().positive().default(60),
      })
      .strict()
      .prefault({}),
    policy: z.string().default("./policy.yaml"),
    /** Trusted lookups used by policy facts, e.g. the real amount paid for an order. */
    resolvers: z.record(z.string(), httpCall).default({}),
    /** Credential broker: tools the server executes itself, injecting secrets the agent never sees. */
    execute: z.record(z.string(), httpCall).default({}),
    /** Hosted dashboard. Receives decision metadata only (see docs/control-plane-protocol.md). */
    control_plane: z
      .object({
        url: z.string().url(),
        /** Workspace ingest key, usually "${COUNTERSIGN_CLOUD_KEY}". */
        key: z.string().min(1),
        interval_ms: z.number().int().positive().default(2000),
      })
      .strict()
      .optional(),
    /** Slack approvals. With a bot token: interactive Approve/Reject in Slack. With only a webhook: a link to the approval page. */
    slack: z
      .object({
        bot_token: z.string().optional(),
        signing_secret: z.string().optional(),
        channel: z.string().optional(),
        webhook_url: z.string().optional(),
      })
      .strict()
      .optional(),
  })
  .strict();

export type ServerConfig = z.infer<typeof configSchema>;
export type HttpCall = z.infer<typeof httpCall>;

export type Loaded = {
  config: ServerConfig;
  policy: CompiledPolicy;
  policyHash: string;
  policyPath: string;
  secrets: { agentToken: string; adminToken: string; hmacKey: string };
};

export function sha256(s: string | Buffer): string {
  return createHash("sha256").update(s).digest("hex");
}

export function loadPolicyFile(path: string): { policy: CompiledPolicy; hash: string } {
  const raw = parseYaml(readFileSync(path, "utf8")) ?? {};
  const res = parsePolicy(raw);
  if (!res.ok) {
    throw new Error(`Invalid policy ${path}:\n${res.errors.map((e) => `  ${e.path}: ${e.message}`).join("\n")}`);
  }
  return { policy: res.policy, hash: sha256(canonicalize(raw)) };
}

export function loadConfig(configPath: string, env: NodeJS.ProcessEnv = process.env): Loaded {
  const base = dirname(resolve(configPath));
  const raw = parseYaml(readFileSync(configPath, "utf8")) ?? {};
  const config = configSchema.parse(raw);
  const dbFromEnv = env.COUNTERSIGN_DB_URL;
  if (dbFromEnv) config.server.db = dbFromEnv;
  else if (config.server.db !== ":memory:" && !/^postgres(ql)?:\/\//.test(config.server.db)) config.server.db = resolve(base, config.server.db);
  config.server.signing_key_file = resolve(base, config.server.signing_key_file);
  // ${ENV} references in control-plane and Slack settings are resolved here, server-side only.
  const sub = (v: string | undefined) => v?.replace(/\$\{(\w+)\}/g, (_, n: string) => env[n] ?? "");
  if (config.control_plane) config.control_plane.key = sub(config.control_plane.key)!;
  if (config.slack) {
    config.slack.bot_token = sub(config.slack.bot_token);
    config.slack.signing_secret = sub(config.slack.signing_secret);
    config.slack.webhook_url = sub(config.slack.webhook_url);
  }
  const policyPath = resolve(base, config.policy);
  const { policy, hash } = loadPolicyFile(policyPath);

  const need = (name: string) => {
    const v = env[name];
    if (!v || v.length < 16) throw new Error(`${name} must be set (16+ characters)`);
    return v;
  };
  return {
    config,
    policy,
    policyHash: hash,
    policyPath,
    secrets: { agentToken: need("COUNTERSIGN_AGENT_TOKEN"), adminToken: need("COUNTERSIGN_ADMIN_TOKEN"), hmacKey: need("COUNTERSIGN_SECRET") },
  };
}

/** Fill {placeholders} in a URL from args, and ${SECRETS} in headers from the environment. */
export function renderCall(call: HttpCall, args: Record<string, unknown>, env: NodeJS.ProcessEnv = process.env) {
  const url = call.url.replace(/\{(\w+)\}/g, (_, k: string) => encodeURIComponent(String(args[k] ?? "")));
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(call.headers)) {
    headers[k] = v.replace(/\$\{(\w+)\}/g, (_, name: string) => {
      const s = env[name];
      if (s === undefined) throw new Error(`secret ${name} is not set`);
      return s;
    });
  }
  return { url, headers, method: call.method, timeout: call.timeout_ms };
}
